/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <openssl/ssl.h>
#include <openssl/hpke.h>
#include "testutil.h"
#include "helpers/ssltestlib.h"
#include "internal/packet.h"
#include "internal/ssl_unwrap.h"
#include "../ssl/ssl_local.h"

#ifndef OPENSSL_NO_ECH

#define DEF_CERTS_DIR "test/certs"

static OSSL_LIB_CTX *libctx = NULL;
static char *propq = NULL;
static int verbose = 0;
static char *certsdir = NULL;
static char *cert = NULL;
static char *privkey = NULL;
static char *rootcert = NULL;
static int ch_test_cb_ok = 0;
static int client_ext1_adds = 0;

/* ECH callback */
static unsigned int ech_test_cb(SSL *s, const char *str)
{
    if (verbose)
        TEST_info("ech_test_cb called: str=\n%s", str);
    return 1;
}

/* ClientHello callback */
static int ch_test_cb(SSL *ssl, int *al, void *arg)
{
    char *servername = NULL;
    const unsigned char *pos;
    size_t remaining;
    unsigned int servname_type;
    PACKET pkt, sni, hostname;

    if (verbose) {
        TEST_info("ch_test_cb called");
        if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_ech, &pos, &remaining)) {
            TEST_info("there is an ECH extension");
        } else {
            TEST_info("there is NO ECH extension");
        }
    }
    if (!SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &pos,
            &remaining)
        || remaining <= 2)
        goto give_up;
    if (!PACKET_buf_init(&pkt, pos, remaining)
        || !PACKET_as_length_prefixed_2(&pkt, &sni)
        || !PACKET_get_1(&sni, &servname_type)
        || servname_type != TLSEXT_NAMETYPE_host_name
        || !PACKET_as_length_prefixed_2(&sni, &hostname)
        || (PACKET_remaining(&hostname) > TLSEXT_MAXLEN_host_name)
        || PACKET_contains_zero_byte(&hostname)
        || !PACKET_strndup(&hostname, &servername))
        goto give_up;
    if (verbose)
        TEST_info("servername: %s", servername);
    OPENSSL_free(servername);
    /* signal to caller all is good */
    ch_test_cb_ok = 1;
    return 1;
give_up:
    return 0;
}

/*
 * The define/vars below and the 3 callback functions are modified
 * from test/sslapitest.c
 */
#define TEST_EXT_TYPE1 0xffab /* custom ext type 1: has 1 octet payload */
#define TEST_EXT_TYPE2 0xffcd /* custom ext type 2: no payload */

/* A well-encoded ECH extension value */
static const unsigned char encoded_ech_val[] = {
    0x00, 0x00, 0x01, 0x00, 0x01, 0xf7, 0x00, 0x20,
    0xc9, 0x2c, 0x12, 0xc9, 0xc0, 0x4d, 0x11, 0x5d,
    0x09, 0xe1, 0xeb, 0x7a, 0x18, 0xb2, 0x83, 0x28,
    0x35, 0x00, 0x3c, 0x8d, 0x78, 0x09, 0xfd, 0x09,
    0x84, 0xca, 0x94, 0x77, 0xcf, 0x78, 0xd0, 0x04,
    0x00, 0x90, 0x5e, 0xc7, 0xc0, 0x62, 0x84, 0x8d,
    0x4b, 0x85, 0xd5, 0x6a, 0x9a, 0xc1, 0xc6, 0xc2,
    0x28, 0xac, 0x87, 0xb9, 0x2f, 0x36, 0xa0, 0xf7,
    0x5f, 0xd0, 0x23, 0x7b, 0xf4, 0xc1, 0x62, 0x1c,
    0xf1, 0x91, 0xfd, 0x46, 0x35, 0x41, 0xc9, 0x06,
    0xd3, 0x19, 0xd6, 0x34, 0x01, 0xc3, 0xb3, 0x66,
    0x4e, 0x7a, 0x28, 0xac, 0xd4, 0xd2, 0x35, 0x2b,
    0xd0, 0xc6, 0x94, 0x34, 0xc1, 0x94, 0x62, 0x77,
    0x1b, 0x5a, 0x02, 0x3c, 0xdd, 0xa2, 0x4d, 0x33,
    0xa5, 0xd0, 0x59, 0x12, 0xf5, 0x17, 0x03, 0xe5,
    0xab, 0xbd, 0x83, 0x52, 0x40, 0x6c, 0x99, 0xac,
    0x25, 0x07, 0x63, 0x8c, 0x16, 0x5d, 0x93, 0x34,
    0x56, 0x34, 0x60, 0x86, 0x25, 0xa7, 0x0d, 0xac,
    0xb8, 0x5e, 0x87, 0xc6, 0xf7, 0x23, 0xaf, 0xf8,
    0x3e, 0x2a, 0x46, 0x75, 0xa9, 0x5f, 0xaf, 0xd2,
    0x91, 0xe6, 0x44, 0xcb, 0xe7, 0xe0, 0x85, 0x36,
    0x9d, 0xd2, 0xaf, 0xae, 0xb3, 0x0f, 0x70, 0x6a,
    0xaf, 0x42, 0xc0, 0xb3, 0xe4, 0x65, 0x53, 0x01,
    0x75, 0xbf
};

static int new_add_cb(SSL *s, unsigned int ext_type, unsigned int context,
    const unsigned char **out, size_t *outlen, X509 *x,
    size_t chainidx, int *al, void *add_arg)
{
    int *server = (int *)add_arg;
    unsigned char *data;

    if (*server != SSL_is_server(s))
        return -1;
    if (ext_type == TEST_EXT_TYPE1) {
        if (!SSL_is_server(s))
            client_ext1_adds++;
        if ((data = OPENSSL_malloc(sizeof(*data))) == NULL)
            return -1;
        *data = 1;
        *out = data;
        *outlen = sizeof(*data);
    } else if (ext_type == OSSL_ECH_CURRENT_VERSION) {
        /* inject a sample ECH extension value into the CH */
        if ((data = OPENSSL_memdup(encoded_ech_val,
                 sizeof(encoded_ech_val)))
            == NULL)
            return -1;
        *out = data;
        *outlen = sizeof(encoded_ech_val);
    } else {
        /* inject a TEST_EXT_TYPE2, with a zero-length payload */
        *out = NULL;
        *outlen = 0;
    }
    return 1;
}

static void new_free_cb(SSL *s, unsigned int ext_type, unsigned int context,
    const unsigned char *out, void *add_arg)
{
    OPENSSL_free((unsigned char *)out);
}

static int new_parse_cb(SSL *s, unsigned int ext_type, unsigned int context,
    const unsigned char *in, size_t inlen, X509 *x,
    size_t chainidx, int *al, void *parse_arg)
{
    int *server = (int *)parse_arg;

    if (*server != SSL_is_server(s)
        || inlen != sizeof(char) || *in != 1)
        return -1;
    return 1;
}

/* general test vector values */

/* standard x25519 ech key pair with public key example.com */
static const char pem_kp1[] = "-----BEGIN PRIVATE KEY-----\n"
                              "MC4CAQAwBQYDK2VuBCIEILDIeo9Eqc4K9/uQ0PNAyMaP60qrxiSHT2tNZL3ksIZS\n"
                              "-----END PRIVATE KEY-----\n"
                              "-----BEGIN ECHCONFIG-----\n"
                              "AD7+DQA6bAAgACCY7B0f/3KvHIFdoqFaObdU8YYU+MdBf4vzbLhAAL2QCwAEAAEA\n"
                              "AQALZXhhbXBsZS5jb20AAA==\n"
                              "-----END ECHCONFIG-----\n";
static const char ec_kp1[] = "AD7+DQA6bAAgACCY7B0f/3KvHIFdoqFaObdU8YYU+MdBf4vzbLhAAL2QCwAEAAEAAQALZXhhbXBsZS5jb20AAA==";
static size_t ec_kp1len = sizeof(ec_kp1) - 1;

/*
 * x25519 ech key pair with public key front.server.example, used for
 * in_out test
 */
static const char pem_kp2[] = "-----BEGIN PRIVATE KEY-----\n"
                              "MC4CAQAwBQYDK2VuBCIEIEjRn9R/gwDu11v6bLKaf0AGoe5Etl2g6nU1GdQLTHNe\n"
                              "-----END PRIVATE KEY-----\n"
                              "-----BEGIN ECHCONFIG-----\n"
                              "AEf+DQBDvQAgACCr9pErR7E/gNeoni+0YpDZaMd7XN+hFnCN+H0Xnm1EHQAEAAEAAQAUZnJvbnQuc2VydmVyLmV4YW1wbGUAAA==\n"
                              "-----END ECHCONFIG-----\n";
static const char ec_kp2[] = "AEf+DQBDvQAgACCr9pErR7E/gNeoni+0YpDZaMd7XN+hFnCN+H0Xnm1EHQAEAAEAAQAUZnJvbnQuc2VydmVyLmV4YW1wbGUAAA==";
static size_t ec_kp2len = sizeof(ec_kp2) - 1;

/* another, used in grease/retry-config tests, pn: f1.server.example */
static const char pem_kp3[] = "-----BEGIN PRIVATE KEY-----\n"
                              "MC4CAQAwBQYDK2VuBCIEIDDbFFGbdUUQgKJzx6zaqn0rE8Bi9DJQpkfbAL6HHwtu\n"
                              "-----END PRIVATE KEY-----\n"
                              "-----BEGIN ECHCONFIG-----\n"
                              "AET+DQBAYQAgACAUpnXhRlufbhe61F02+NR7xVA3200ujwOp2JLivunoQAAEAAEA\n"
                              "AQARZjEuc2VydmVyLmV4YW1wbGUAAA==\n"
                              "-----END ECHCONFIG-----\n";

/* standard x25519 ECHConfigList with public key example.com */
static const char pem_pk1[] = "-----BEGIN ECHCONFIG-----\n"
                              "AD7+DQA6bAAgACCY7B0f/3KvHIFdoqFaObdU8YYU+MdBf4vzbLhAAL2QCwAEAAEA\n"
                              "AQALZXhhbXBsZS5jb20AAA==\n"
                              "-----END ECHCONFIG-----\n";

/* an ECDSA private with an x25519 ech public key example.com */
static const char pem_mismatch_priv[] = "-----BEGIN EC PRIVATE KEY-----\n"
                                        "MHcCAQEEIGKONznbHOMEKT4AKMufc37O9lUEBHO+Nb6ztkXhGXLcoAoGCCqGSM49\n"
                                        "AwEHoUQDQgAEYDznfezvj5ufhQsZOQvSdiNpYKCd8tRI1aI3gc4y7gmdDUKpwzHa\n"
                                        "VS4Qq0xyeG6fDMJv668UCotQANFsifGirQ==\n"
                                        "-----END EC PRIVATE KEY-----\n"
                                        "-----BEGIN ECHCONFIG-----\n"
                                        "AD7+DQA6bAAgACCY7B0f/3KvHIFdoqFaObdU8YYU+MdBf4vzbLhAAL2QCwAEAAEA\n"
                                        "AQALZXhhbXBsZS5jb20AAA==\n"
                                        "-----END ECHCONFIG-----\n";

/*
 * This ECHConfigList has 4 entries with different versions,
 * from drafts: 13,10,13,9 - since our runtime no longer supports
 * version 9 or 10, we should see 2 configs loaded.
 */
static const char pem_4_to_2[] = "-----BEGIN ECHCONFIG-----\n"
                                 "APv+DQA6xQAgACBm54KSIPXu+pQq2oY183wt3ybx7CKbBYX0ogPq5u6FegAEAAEA\n"
                                 "AQALZXhhbXBsZS5jb20AAP4KADzSACAAIIP+0Qt0WGBF3H5fz8HuhVRTCEMuHS4K\n"
                                 "hu6ibR/6qER4AAQAAQABAAAAC2V4YW1wbGUuY29tAAD+DQA6QwAgACB3xsNUtSgi\n"
                                 "piYpUkW6OSrrg03I4zIENMFa0JR2+Mm1WwAEAAEAAQALZXhhbXBsZS5jb20AAP4J\n"
                                 "ADsAC2V4YW1wbGUuY29tACCjJCv5w/yaHjbOc6nVuM/GksIGLgDR+222vww9dEk8\n"
                                 "FwAgAAQAAQABAAAAAA==\n"
                                 "-----END ECHCONFIG-----\n";

/* mis-spelled PEM string */
static const char pem_typo[] = "-----BEGIN PRIVATE KEY-----\n"
                               "MC4CAQAwBQYDK2VuBCIEILDIeo9Eqc4K9/uQ0PNAyMaP60qrxiSHT2tNZL3ksIZS\n"
                               "-----END PRIVATE KEY-----\n"
                               "-----BEGIN ExHCOxFIG-----\n"
                               "AD7+DQA6bAAgACCY7B0f/3KvHIFdoqFaObdU8YYU+MdBf4vzbLhAAL2QCwAEAAEA\n"
                               "AQALZXhhbXBsZS5jb20AAA==\n"
                               "-----END ExHCOxFIG-----\n";

/* single-line base64(ECHConfigList) form of pem_pk1 */
static const char b64_pk1[] = "AD7+DQA6bAAgACCY7B0f/3KvHIFdoqFaObdU8YYU+MdBf4vzbLhAAL2QCwAEAAEA"
                              "AQALZXhhbXBsZS5jb20AAA==";

/* single-line base64(ECHConfigList) form of pem_6_to3 */
static const char b64_6_to_3[] = "AXn+DQA6xQAgACBm54KSIPXu+pQq2oY183wt3ybx7CKbBYX0ogPq5u6FegAEAAE"
                                 "AAQALZXhhbXBsZS5jb20AAP4KADzSACAAIIP+0Qt0WGBF3H5fz8HuhVRTCEMuHS"
                                 "4Khu6ibR/6qER4AAQAAQABAAAAC2V4YW1wbGUuY29tAAD+CQA7AAtleGFtcGxlL"
                                 "mNvbQAgoyQr+cP8mh42znOp1bjPxpLCBi4A0ftttr8MPXRJPBcAIAAEAAEAAQAA"
                                 "AAD+DQA6QwAgACB3xsNUtSgipiYpUkW6OSrrg03I4zIENMFa0JR2+Mm1WwAEAAE"
                                 "AAQALZXhhbXBsZS5jb20AAP4KADwDACAAIH0BoAdiJCX88gv8nYpGVX5BpGBa9y"
                                 "T0Pac3Kwx6i8URAAQAAQABAAAAC2V4YW1wbGUuY29tAAD+DQA6QwAgACDcZIAx7"
                                 "OcOiQuk90VV7/DO4lFQr5I3Zw9tVbK8MGw1dgAEAAEAAQALZXhhbXBsZS5jb20A"
                                 "AA==";

/* same as above but binary encoded */
static const unsigned char bin_6_to_3[] = {
    0x01, 0x79, 0xfe, 0x0d, 0x00, 0x3a, 0xc5, 0x00,
    0x20, 0x00, 0x20, 0x66, 0xe7, 0x82, 0x92, 0x20,
    0xf5, 0xee, 0xfa, 0x94, 0x2a, 0xda, 0x86, 0x35,
    0xf3, 0x7c, 0x2d, 0xdf, 0x26, 0xf1, 0xec, 0x22,
    0x9b, 0x05, 0x85, 0xf4, 0xa2, 0x03, 0xea, 0xe6,
    0xee, 0x85, 0x7a, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00,
    0xfe, 0x0a, 0x00, 0x3c, 0xd2, 0x00, 0x20, 0x00,
    0x20, 0x83, 0xfe, 0xd1, 0x0b, 0x74, 0x58, 0x60,
    0x45, 0xdc, 0x7e, 0x5f, 0xcf, 0xc1, 0xee, 0x85,
    0x54, 0x53, 0x08, 0x43, 0x2e, 0x1d, 0x2e, 0x0a,
    0x86, 0xee, 0xa2, 0x6d, 0x1f, 0xfa, 0xa8, 0x44,
    0x78, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00,
    0xfe, 0x09, 0x00, 0x3b, 0x00, 0x0b, 0x65, 0x78,
    0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
    0x6d, 0x00, 0x20, 0xa3, 0x24, 0x2b, 0xf9, 0xc3,
    0xfc, 0x9a, 0x1e, 0x36, 0xce, 0x73, 0xa9, 0xd5,
    0xb8, 0xcf, 0xc6, 0x92, 0xc2, 0x06, 0x2e, 0x00,
    0xd1, 0xfb, 0x6d, 0xb6, 0xbf, 0x0c, 0x3d, 0x74,
    0x49, 0x3c, 0x17, 0x00, 0x20, 0x00, 0x04, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xfe,
    0x0d, 0x00, 0x3a, 0x43, 0x00, 0x20, 0x00, 0x20,
    0x77, 0xc6, 0xc3, 0x54, 0xb5, 0x28, 0x22, 0xa6,
    0x26, 0x29, 0x52, 0x45, 0xba, 0x39, 0x2a, 0xeb,
    0x83, 0x4d, 0xc8, 0xe3, 0x32, 0x04, 0x34, 0xc1,
    0x5a, 0xd0, 0x94, 0x76, 0xf8, 0xc9, 0xb5, 0x5b,
    0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 0x0b,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
    0x63, 0x6f, 0x6d, 0x00, 0x00, 0xfe, 0x0a, 0x00,
    0x3c, 0x03, 0x00, 0x20, 0x00, 0x20, 0x7d, 0x01,
    0xa0, 0x07, 0x62, 0x24, 0x25, 0xfc, 0xf2, 0x0b,
    0xfc, 0x9d, 0x8a, 0x46, 0x55, 0x7e, 0x41, 0xa4,
    0x60, 0x5a, 0xf7, 0x24, 0xf4, 0x3d, 0xa7, 0x37,
    0x2b, 0x0c, 0x7a, 0x8b, 0xc5, 0x11, 0x00, 0x04,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0b,
    0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
    0x63, 0x6f, 0x6d, 0x00, 0x00, 0xfe, 0x0d, 0x00,
    0x3a, 0x43, 0x00, 0x20, 0x00, 0x20, 0xdc, 0x64,
    0x80, 0x31, 0xec, 0xe7, 0x0e, 0x89, 0x0b, 0xa4,
    0xf7, 0x45, 0x55, 0xef, 0xf0, 0xce, 0xe2, 0x51,
    0x50, 0xaf, 0x92, 0x37, 0x67, 0x0f, 0x6d, 0x55,
    0xb2, 0xbc, 0x30, 0x6c, 0x35, 0x76, 0x00, 0x04,
    0x00, 0x01, 0x00, 0x01, 0x00, 0x0b, 0x65, 0x78,
    0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f,
    0x6d, 0x00, 0x00
};

/* base64(ECHConfigList) with corrupt ciphersuite length and public_name */
static const char b64_bad_cs[] = "AD7+DQA6uAAgACAogff+HZbirYdQCfXI01GBPP8AEKYyK/D/0DoeXD84fgAQAAE"
                                 "AAQgLZXhhbUNwbGUuYwYAAAAAQwA=";

/* An ECHConfigList with one ECHConfig but of the wrong version */
static const unsigned char bin_bad_ver[] = {
    0x00, 0x3e, 0xfe, 0xff, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/*
 * An ECHConflgList with 2 ECHConfig values that are both
 * of the wrong version. The versions here are 0xfe03 (we
 * currently support only 0xfe0d)
 */
static const unsigned char bin_bad_ver2[] = {
    0x00, 0x80, 0xfe, 0x03, 0x00, 0x3c, 0x00, 0x00,
    0x20, 0x00, 0x20, 0x71, 0xa5, 0xe0, 0xb4, 0x6d,
    0xdf, 0xa4, 0xda, 0xed, 0x69, 0xa5, 0xc7, 0x8b,
    0x9d, 0xa5, 0x13, 0x0c, 0x36, 0x83, 0x7a, 0x03,
    0x72, 0x1d, 0xf6, 0x1e, 0xc5, 0x83, 0x1a, 0x11,
    0x73, 0xce, 0x2d, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0d, 0x70, 0x61, 0x72, 0x74, 0x31,
    0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x00, 0x00, 0xfe, 0x03, 0x00, 0x3c, 0x00, 0x00,
    0x20, 0x00, 0x20, 0x69, 0x88, 0xfd, 0x8f, 0xc9,
    0x0b, 0xb7, 0x2d, 0x96, 0x6d, 0xe0, 0x22, 0xf0,
    0xc8, 0x1b, 0x62, 0x2b, 0x1c, 0x94, 0x96, 0xad,
    0xef, 0x55, 0xdb, 0x9f, 0xeb, 0x0d, 0xa1, 0x4b,
    0x0c, 0xd7, 0x36, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0d, 0x70, 0x61, 0x72, 0x74, 0x32,
    0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x00, 0x00
};

/*
 * An ECHConfigList with one ECHConfig with an all-zero public value.
 * That should be ok, for 25519, but hey, just in case:-)
 */
static const unsigned char bin_zero[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/*
 * The next set of samples are syntactically invalid
 * Proper fuzzing is still needed but no harm having
 * these too. Generally these are bad version of
 * our nominal encoding with some octet(s) replaced
 * by 0xFF values. Other hex letters are lowercase
 * so you can find the altered octet(s).
 */

/* wrong overall length (replacing 0x3e with 0xFF) */
static const unsigned char bin_bad_olen[] = {
    0x00, 0xFF, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0xFF, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* wrong ECHConfig inner length (replacing 0x3a with 0xFF) */
static const unsigned char bin_bad_ilen[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0xFF, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* wrong length for public key (replaced 0x20 with 0xFF) */
static const unsigned char bin_bad_pklen[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0xFF, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* wrong length for ciphersuites (replaced 0x04 with 0xFF) */
static const unsigned char bin_bad_cslen[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0xFF, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* wrong length for public name (replaced 0x0b with 0xFF) */
static const unsigned char bin_bad_pnlen[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0xFF, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* non-zero extension length (0xFF at end) but no extension value */
static const unsigned char bin_bad_extlen[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0xFF
};

/*
 * The next set have bad kem, kdf or aead values - this time with
 * 0xAA as the replacement value
 */

/* wrong KEM ID (replaced 0x20 with 0xAA) */
static const unsigned char bin_bad_kemid[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0xAA, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* wrong KDF ID (replaced 0x01 with 0xAA) */
static const unsigned char bin_bad_kdfid[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0xAA, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* wrong AEAD ID (replaced 0x01 with 0xAA) */
static const unsigned char bin_bad_aeadid[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0xAA, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* ECHConfig supports two symmetric suites */
static const unsigned char bin_multi_suite[] = {
    0x00, 0x42, 0xfe, 0x0d, 0x00, 0x3e, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x08, 0x00, 0x01, 0x00,
    0x01,
    0x00, 0x02, 0x00, 0x02,
    0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/*
 * sorta wrong AEAD ID; replaced 0x0001 with 0xFFFF
 * which is the export only pseudo-aead-id - that
 * should not work in our test, same as the others,
 * but worth a specific test, as it'll fail in a
 * different manner
 */
static const unsigned char bin_bad_aeadid_ff[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0xFF,
    0xFF, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/*
 * An ECHConfigList with a bad ECHConfig
 * (aead is 0xFFFF), followed by a good
 * one.
 */
static const unsigned char bin_bad_then_good[] = {
    0x00, 0x7c, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0xFF,
    0xFF, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00,
    0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00, 0x20, 0x00,
    0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2, 0xc5, 0xfe,
    0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c, 0xa4, 0x33,
    0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e, 0x5a, 0x42,
    0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73, 0x60, 0x16,
    0x3c, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00,
    0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* couple of harmless extensions */
static const unsigned char bin_ok_exts[] = {
    0x00, 0x47, 0xfe, 0x0d, 0x00, 0x43, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x09,
    0x0a, 0x0b, 0x00, 0x00, 0x0c, 0x0d, 0x00, 0x01,
    0x02
};

/* one "mandatory" extension (high bit of type set) */
static const unsigned char bin_mand_ext[] = {
    0x00, 0x47, 0xfe, 0x0d, 0x00, 0x43, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x09,
    0x0a, 0x0b, 0x00, 0x00, 0xFc, 0x0d, 0x00, 0x01,
    0x02
};

/* extension with bad length (0xFFFF) */
static const unsigned char bin_bad_inner_extlen[] = {
    0x00, 0x47, 0xfe, 0x0d, 0x00, 0x43, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x09,
    0x0a, 0x0b, 0x00, 0x00, 0x0c, 0x0d, 0x00, 0xFF,
    0x02
};

/* good, other than a NUL inside the public_name */
static const unsigned char bin_nul_in_pn[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x00, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* good, other than a dot at the end of the public_name */
static const unsigned char bin_pn_dot_at_end[] = {
    0x00, 0x3e, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x2e, 0x00, 0x00
};

/*
 * An ECHConfigList with a good ECHConfig followed by a bad
 * one with the 1st internal length (0xFFFF) too big
 */
static const unsigned char bin_good_then_bad[] = {
    0x00, 0x7c, 0xfe, 0x0d, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00,
    0xfe, 0x0d, 0xFF, 0xFF, 0xbb, 0x00, 0x20, 0x00,
    0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2, 0xc5, 0xfe,
    0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c, 0xa4, 0x33,
    0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e, 0x5a, 0x42,
    0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73, 0x60, 0x16,
    0x3c, 0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00,
    0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x2e, 0x63, 0x6f, 0x6d, 0x00, 0x00
};

/* generally very short:-) */
static const unsigned char bin_short[] = {
    0x00, 0x05, 0xfe, 0x0d, 0x00, 0x01, 0x01
};

/* kind of an empty value */
static const unsigned char bin_empty[] = {
    0x00, 0x00
};

/*
 * An ECHConfigList with an unsupported ECHConfig and
 * that's too short.
 */
static const unsigned char bin_ver_short[] = {
    0x00, 0x3e, 0xfe, 0xFF, 0x00, 0x3a, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x20, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00
};

/*
 * too-long extension - OSSL_ECH_MAX_ECHCONFIGEXT_LEN is
 * 512, this is 513 (0x0201), end of the 8-th line
 * */
static const unsigned char bin_long_ext[] = {
    0x02, 0x43, 0xfe, 0x0d, 0x02, 0x3f, 0xbb, 0x00,
    0x20, 0x00, 0x20, 0x62, 0xc7, 0x60, 0x7b, 0xf2,
    0xc5, 0xfe, 0x11, 0x08, 0x44, 0x6f, 0x13, 0x2c,
    0xa4, 0x33, 0x9c, 0xf1, 0x9d, 0xf1, 0x55, 0x2e,
    0x5a, 0x42, 0x96, 0x0f, 0xd0, 0x2c, 0x69, 0x73,
    0x60, 0x16, 0x3c, 0x00, 0x04, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70,
    0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0x02, 0x05,
    0xFF, 0xFF, 0x02, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00
};

/* struct for ingest test vector and results */
typedef struct INGEST_TV_T {
    char *name; /* name for verbose output */
    const unsigned char *tv; /* test vector */
    size_t len; /* len(tv) - sizeof(tv) if binary, subtract 1 for strings */
    int pemenc; /* whether PEM encoded (1) or not (0) */
    int read; /* result expected from read function on tv */
    int keysb4; /* the number of private keys expected before downselect */
    int entsb4; /* the number of public keys b4 */
    int index; /* the index to use for downselect */
    int expected; /* the result expected from a downselect */
    int keysaftr; /* the number of keys expected after downselect */
    int entsaftr; /* the number of public keys after */
} ingest_tv_t;

static ingest_tv_t ingest_tvs[] = {
    /* PEM test vectors */
    { "PEM basic/last", (unsigned char *)pem_kp1, sizeof(pem_kp1) - 1,
        1, 1, 1, 1, OSSL_ECHSTORE_LAST, 1, 1, 1 },
    { "PEM basic/0", (unsigned char *)pem_pk1, sizeof(pem_pk1) - 1,
        1, 1, 0, 1, 0, 1, 0, 1 },
    { "PEM basic/2nd", (unsigned char *)pem_pk1, sizeof(pem_pk1) - 1,
        1, 1, 0, 1, 2, 0, 0, 1 },
    { "ECDSA priv + 25519 pub", (unsigned char *)pem_mismatch_priv,
        sizeof(pem_mismatch_priv) - 1,
        1, 0, 0, 0, 0, 0, 0, 0 },
    { "PEM string typo", (unsigned char *)pem_typo, sizeof(pem_typo) - 1,
        1, 0, 0, 0, 0, 0, 0, 0 },
    /* downselect from the 2, at each position */
    { "PEM 4->2/0", (unsigned char *)pem_4_to_2, sizeof(pem_4_to_2) - 1,
        1, 1, 0, 2, 0, 1, 0, 1 },
    { "PEM 4->2/1", (unsigned char *)pem_4_to_2, sizeof(pem_4_to_2) - 1,
        1, 1, 0, 2, 1, 1, 0, 1 },
    /* in the next one below, downselect fails, so we still have 2 entries */
    { "PEM 4->2/2", (unsigned char *)pem_4_to_2, sizeof(pem_4_to_2) - 1,
        1, 1, 0, 2, 3, 0, 0, 2 },
    /* b64 test vectors */
    { "B64 basic/last", (unsigned char *)b64_pk1, sizeof(b64_pk1) - 1,
        0, 1, 0, 1, OSSL_ECHSTORE_LAST, 1, 0, 1 },
    { "B64 6->3/2", (unsigned char *)b64_6_to_3, sizeof(b64_6_to_3) - 1,
        0, 1, 0, 3, 2, 1, 0, 1 },
    { "B64 bad suitelen", (unsigned char *)b64_bad_cs, sizeof(b64_bad_cs) - 1,
        0, 0, 0, 0, 0, 0, 0, 0 },
    /* binary test vectors */
    { "bin 6->3/2", (unsigned char *)bin_6_to_3, sizeof(bin_6_to_3),
        0, 1, 0, 3, 2, 1, 0, 1 },
    { "bin 2 symm suites", (unsigned char *)bin_multi_suite,
        sizeof(bin_multi_suite),
        0, 1, 0, 1, OSSL_ECHSTORE_LAST, 1, 0, 1 },
    { "bin all-zero pub", (unsigned char *)bin_zero, sizeof(bin_zero),
        0, 1, 0, 1, OSSL_ECHSTORE_LAST, 1, 0, 1 },
    { "bin ok exts", (unsigned char *)bin_ok_exts, sizeof(bin_ok_exts),
        0, 1, 0, 1, OSSL_ECHSTORE_LAST, 1, 0, 1 },
    { "bin bad ver", (unsigned char *)bin_bad_ver, sizeof(bin_bad_ver),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin 2 bad ver", (unsigned char *)bin_bad_ver2, sizeof(bin_bad_ver2),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad len", (unsigned char *)bin_bad_olen, sizeof(bin_bad_olen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad inner len", (unsigned char *)bin_bad_ilen, sizeof(bin_bad_ilen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad pk len", (unsigned char *)bin_bad_pklen, sizeof(bin_bad_pklen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad suitelen", (unsigned char *)bin_bad_cslen, sizeof(bin_bad_cslen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad pn len", (unsigned char *)bin_bad_pnlen, sizeof(bin_bad_pnlen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad extlen", (unsigned char *)bin_bad_extlen, sizeof(bin_bad_extlen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad kemid", (unsigned char *)bin_bad_kemid, sizeof(bin_bad_kemid),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad kdfid", (unsigned char *)bin_bad_kdfid, sizeof(bin_bad_kdfid),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad aeadid", (unsigned char *)bin_bad_aeadid, sizeof(bin_bad_aeadid),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin exp aeadid", (unsigned char *)bin_bad_aeadid_ff,
        sizeof(bin_bad_aeadid_ff),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad,good", (unsigned char *)bin_bad_then_good,
        sizeof(bin_bad_then_good),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin mand ext", (unsigned char *)bin_mand_ext, sizeof(bin_mand_ext),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin bad inner extlen", (unsigned char *)bin_bad_inner_extlen,
        sizeof(bin_bad_inner_extlen),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin NUL in PN", (unsigned char *)bin_nul_in_pn, sizeof(bin_nul_in_pn),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin PN ends in dot", (unsigned char *)bin_pn_dot_at_end,
        sizeof(bin_pn_dot_at_end),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin short", (unsigned char *)bin_short, sizeof(bin_short),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin empty", (unsigned char *)bin_empty, sizeof(bin_empty),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin ver short", (unsigned char *)bin_ver_short, sizeof(bin_ver_short),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin long ext", (unsigned char *)bin_long_ext, sizeof(bin_long_ext),
        0, 0, 0, 0, 0, 0, 0, 0 },
    { "bin good then bad", (unsigned char *)bin_good_then_bad,
        sizeof(bin_good_then_bad),
        0, 0, 0, 0, 0, 0, 0, 0 },
};

/* similar, but slightly simpler setup for file reading tests */
typedef struct FNT_T {
    char *fname; /* relative file name */
    int read; /* expected result from a pem_read of that */
} fnt_t;

static fnt_t fnames[] = {
    { "echdir/ech-eg.pem", 1 },
    { "echdir/ech-mid.pem", 1 },
    { "echdir/ech-big.pem", 1 },
    { "echdir/ech-giant.pem", 0 },
    { "echdir/ech-rsa.pem", 0 },
};

/* string from which we construct varieties of HPKE suite */
static const char *kem_str_list[] = {
    "P-256",
    "P-384",
    "P-521",
    "x25519",
    "x448",
};
static const char *kdf_str_list[] = {
    "hkdf-sha256",
    "hkdf-sha384",
    "hkdf-sha512",
};
static const char *aead_str_list[] = {
    "aes-128-gcm",
    "aes-256-gcm",
#if !defined(OPENSSL_NO_CHACHA) && !defined(OPENSSL_NO_POLY1305)
    "chacha20-poly1305",
#endif
};

typedef enum OPTION_choice {
    OPT_ERR = -1,
    OPT_EOF = 0,
    OPT_VERBOSE,
    OPT_TEST_ENUM
} OPTION_CHOICE;

const OPTIONS *test_get_options(void)
{
    static const OPTIONS test_options[] = {
        OPT_TEST_OPTIONS_DEFAULT_USAGE,
        { "v", OPT_VERBOSE, '-', "Enable verbose mode" },
        { OPT_HELP_STR, 1, '-', "Run ECH tests\n" },
        { NULL }
    };
    return test_options;
}

/*
 * For the relevant test vector in our array above:
 * - try decode
 * - if not expected to decode, we're done
 * - check we got the right number of keys/ECHConfig values
 * - do some calls with getting info, downselecting etc. and
 *   check results as expected
 * - do a write_pem call on the results
 * - flush keys 'till now and check they're all gone
 */
static int ech_ingest_test(int run)
{
    OSSL_ECHSTORE *es = NULL;
    BIO *in = NULL, *out = NULL;
    int i, rv = 0, keysb4, keysaftr, actual_ents = 0, has_priv, for_retry;
    ingest_tv_t *tv = &ingest_tvs[run];
    time_t secs = 0, add_time = 0, flush_time = 0;
    char *pn = NULL, *ec = NULL;

    if ((in = BIO_new(BIO_s_mem())) == NULL
        || BIO_write(in, tv->tv, (int)tv->len) <= 0
        || (out = BIO_new(BIO_s_mem())) == NULL
        || (es = OSSL_ECHSTORE_new(NULL, NULL)) == NULL)
        goto end;
    if (verbose)
        TEST_info("Iteration: %d %s", run + 1, tv->name);
    /* just in case of bad edits to table */
    if (tv->pemenc != 1 && tv->pemenc != 0) {
        TEST_info("Bad test vector entry");
        goto end;
    }
    add_time = time(0);
    if (tv->pemenc == 1
        && !TEST_int_eq(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_NO_RETRY),
            tv->read))
        goto end;
    if (tv->pemenc != 1
        && !TEST_int_eq(OSSL_ECHSTORE_read_echconfiglist(es, in), tv->read))
        goto end;
    /* if we provided a deliberately bad tv then we're done */
    if (tv->read != 1) {
        rv = 1;
        goto end;
    }
    if (!TEST_true(OSSL_ECHSTORE_num_keys(es, &keysb4))
        || !TEST_true(OSSL_ECHSTORE_num_entries(es, &actual_ents))
        || !TEST_int_eq(keysb4, tv->keysb4)
        || !TEST_int_eq(actual_ents, tv->entsb4)
        || !TEST_int_eq(OSSL_ECHSTORE_get1_info(es, -1, &secs, &pn, &ec,
                            &has_priv, &for_retry),
            0))
        goto end;
    OPENSSL_free(pn);
    pn = NULL;
    OPENSSL_free(ec);
    ec = NULL;
    for (i = 0; i != actual_ents; i++) {
        if (!TEST_true(OSSL_ECHSTORE_get1_info(es, i, &secs, &pn, &ec,
                &has_priv, &for_retry)))
            goto end;
        OPENSSL_free(pn);
        pn = NULL;
        OPENSSL_free(ec);
        ec = NULL;
    }
    /* ensure silly index fails ok */
    if (!TEST_false(OSSL_ECHSTORE_downselect(es, -20))
        || !TEST_int_eq(OSSL_ECHSTORE_downselect(es, tv->index), tv->expected)
        || !TEST_true(OSSL_ECHSTORE_num_keys(es, &keysaftr))
        || !TEST_int_eq(keysaftr, tv->keysaftr)
        || !TEST_true(OSSL_ECHSTORE_num_entries(es, &actual_ents))
        || !TEST_int_eq(actual_ents, tv->entsaftr)
        || !TEST_true(OSSL_ECHSTORE_write_pem(es, OSSL_ECHSTORE_LAST, out))
        || !TEST_true(OSSL_ECHSTORE_write_pem(es, OSSL_ECHSTORE_ALL, out))
        || !TEST_false(OSSL_ECHSTORE_write_pem(es, 100, out)))
        goto end;
    flush_time = time(0);
    /*
     * Occasionally, flush_time will be 1 more than add_time. We'll
     * check for that as that should catch a few more code paths
     * in the flush_keys API.
     * When flush_time is 1 more, we may or may not have flushed
     * the one and only key (depending on which "side" of the second
     * it was generated, so we may be left with 0 or 1 keys.
     */
    if (!TEST_true(OSSL_ECHSTORE_flush_keys(es, flush_time - add_time))
        || !TEST_int_eq(OSSL_ECHSTORE_num_keys(es, &keysaftr), 1)
        || ((flush_time <= add_time) && !TEST_int_eq(keysaftr, 0))
        || ((flush_time > add_time) && !TEST_int_eq(keysaftr, 1)
            && !TEST_int_eq(keysaftr, 0))) {
        TEST_info("Flush time: %lld, add_time: %lld", (long long)flush_time,
            (long long)add_time);
        goto end;
    }
    rv = 1;
end:
    OPENSSL_free(pn);
    OPENSSL_free(ec);
    OSSL_ECHSTORE_free(es);
    BIO_free_all(in);
    BIO_free_all(out);
    return rv;
}

/* make a bunch of calls with bad, mostly NULL, arguments */
static int ech_store_null_calls(void)
{
    int rv = 0, count = 0, has_priv, for_retry;
    OSSL_ECHSTORE *es = OSSL_ECHSTORE_new(NULL, NULL);
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    BIO *inout = BIO_new(BIO_s_mem());
    EVP_PKEY *priv = EVP_PKEY_new();
    time_t secs;
    char *pn = NULL, *ec = NULL;

    OSSL_ECHSTORE_free(NULL);
    if (!TEST_false(OSSL_ECHSTORE_new_config(NULL, OSSL_ECH_CURRENT_VERSION,
            0, "example.com", hpke_suite))
        || !TEST_false(OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION,
            0, NULL, hpke_suite))
        || !TEST_false(OSSL_ECHSTORE_new_config(es, 0xffff, 0,
            "example.com", hpke_suite)))
        goto end;
    hpke_suite.kdf_id = 0xAAAA; /* a bad value */
    if (!TEST_false(OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION,
            0, "example.com", hpke_suite))
        || !TEST_false(OSSL_ECHSTORE_write_pem(NULL, 0, inout))
        || !TEST_false(OSSL_ECHSTORE_write_pem(es, 0, NULL))
        || !TEST_false(OSSL_ECHSTORE_write_pem(es, 100, inout))
        || !TEST_false(OSSL_ECHSTORE_read_echconfiglist(NULL, inout))
        || !TEST_false(OSSL_ECHSTORE_read_echconfiglist(es, NULL))
        || !TEST_false(OSSL_ECHSTORE_get1_info(NULL, 0, &secs, &pn, &ec,
            &has_priv, &for_retry))
        || !TEST_false(OSSL_ECHSTORE_downselect(NULL, 0))
        || !TEST_false(OSSL_ECHSTORE_downselect(es, 100))
        || !TEST_false(OSSL_ECHSTORE_set1_key_and_read_pem(NULL, priv,
            inout, 0))
        || !TEST_false(OSSL_ECHSTORE_set1_key_and_read_pem(es, NULL, inout, 0))
        || !TEST_false(OSSL_ECHSTORE_set1_key_and_read_pem(es, priv, NULL, 0))
        || !TEST_false(OSSL_ECHSTORE_set1_key_and_read_pem(es, priv,
            inout, 100))
        /* this one fails 'cause priv has no real value, even if non NULL */
        || !TEST_false(OSSL_ECHSTORE_set1_key_and_read_pem(es, priv, inout,
            OSSL_ECH_NO_RETRY))
        || !TEST_false(OSSL_ECHSTORE_read_pem(NULL, inout, OSSL_ECH_NO_RETRY))
        || !TEST_false(OSSL_ECHSTORE_read_pem(es, NULL, OSSL_ECH_NO_RETRY))
        || !TEST_false(OSSL_ECHSTORE_read_pem(es, inout, 100))
        || !TEST_false(OSSL_ECHSTORE_num_keys(NULL, &count))
        || !TEST_false(OSSL_ECHSTORE_num_keys(es, NULL))
        || !TEST_false(OSSL_ECHSTORE_flush_keys(NULL, 0))
        || !TEST_false(OSSL_ECHSTORE_flush_keys(es, -1))
        || !TEST_false(OSSL_ECHSTORE_num_entries(es, NULL)))
        goto end;
    rv = 1;
end:
    OSSL_ECHSTORE_free(es);
    BIO_free_all(inout);
    EVP_PKEY_free(priv);
    return rv;
}

/* read some files, some that work, some that fail */
static int ech_test_file_read(int run)
{
    int rv = 0;
    OSSL_ECHSTORE *es = NULL;
    BIO *in = NULL;
    fnt_t *ft = &fnames[run];
    char *fullname = NULL;
    size_t fnlen = 0;

    es = OSSL_ECHSTORE_new(NULL, NULL);
    if (es == NULL)
        goto end;
    fnlen = strlen(certsdir) + 1 + strlen(ft->fname) + 1;
    fullname = OPENSSL_malloc(fnlen);
    if (fullname == NULL)
        goto end;
    snprintf(fullname, fnlen, "%s/%s", certsdir, ft->fname);
    if (verbose)
        TEST_info("testing read of %s", fullname);
    in = BIO_new_file(fullname, "r");
    if (in == NULL) {
        TEST_info("BIO_new_file failed for %s", ft->fname);
        goto end;
    }
    if (!TEST_int_eq(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_NO_RETRY),
            ft->read))
        goto end;
    rv = 1;
end:
    OPENSSL_free(fullname);
    OSSL_ECHSTORE_free(es);
    BIO_free_all(in);
    return rv;
}

/* calls with bad, NULL, and simple, arguments, for generic code coverage  */
static int ech_api_basic_calls(void)
{
    int rv = 0;
    SSL_CTX *ctx = NULL;
    SSL *s = NULL;
    OSSL_ECHSTORE *es = NULL, *es1 = NULL;
    char *rinner = NULL, *inner = "inner.example.com";
    char *router = NULL, *outer = "example.com";
    unsigned char alpns[] = { 'h', '2' };
    size_t alpns_len = sizeof(alpns);
    char *gsuite = "X25519,hkdf-sha256,aes-256-gcm";
    uint16_t gtype = 0xfe09;
    unsigned char *rc = NULL;
    size_t rclen = 0;
    BIO *in = NULL;

    /* NULL args */
    if (!TEST_false(SSL_CTX_set1_echstore(NULL, NULL))
        || !TEST_false(SSL_set1_echstore(NULL, NULL))
        || !TEST_ptr_eq(SSL_CTX_get1_echstore(NULL), NULL)
        || !TEST_ptr_eq(SSL_get1_echstore(NULL), NULL)
        || !TEST_false(SSL_ech_set1_server_names(NULL, NULL, NULL, -1))
        || !TEST_false(SSL_ech_set1_outer_server_name(NULL, NULL, -1))
        || !TEST_false(SSL_CTX_ech_set1_outer_alpn_protos(NULL, NULL, -1))
        || !TEST_false(SSL_ech_set1_outer_alpn_protos(NULL, NULL, -1))
        || !TEST_false(SSL_ech_set1_grease_suite(NULL, NULL))
        || !TEST_false(SSL_ech_set_grease_type(NULL, 0)))
        goto end;
    SSL_CTX_ech_set_callback(NULL, NULL);
    SSL_ech_set_callback(NULL, NULL);
    if (!TEST_false(SSL_ech_get1_retry_config(NULL, NULL, NULL))
        || !TEST_int_eq(SSL_ech_get1_status(NULL, &rinner, &router),
            SSL_ECH_STATUS_FAILED))
        goto end;

    /* add an ECHConfigList with extensions to exercise init code */
    if (!TEST_ptr(es = OSSL_ECHSTORE_new(NULL, NULL))
        || !TEST_ptr(in = BIO_new(BIO_s_mem()))
        || !TEST_int_gt(BIO_write(in, bin_ok_exts, sizeof(bin_ok_exts)), 0)
        || !TEST_true(OSSL_ECHSTORE_read_echconfiglist(es, in))
        || !TEST_ptr(ctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method())))
        goto end;
    /* check status of SSL connection before OSSL_ECHSTORE set */
    if (!TEST_ptr(s = SSL_new(ctx))
        || !TEST_int_eq(SSL_ech_get1_status(s, NULL, NULL),
            SSL_ECH_STATUS_FAILED)
        || !TEST_int_eq(SSL_ech_get1_status(s, &rinner, &router),
            SSL_ECH_STATUS_NOT_CONFIGURED))
        goto end;
    SSL_set_options(s, SSL_OP_ECH_GREASE);
    if (!TEST_int_eq(SSL_ech_get1_status(s, &rinner, &router),
            SSL_ECH_STATUS_GREASE))
        goto end;
    SSL_free(s);
    s = NULL; /* for some other tests */
    if (!TEST_true(SSL_CTX_set1_echstore(ctx, es)))
        goto end;
    if (!TEST_ptr((es1 = SSL_CTX_get1_echstore(ctx))))
        goto end;
    OSSL_ECHSTORE_free(es1);
    es1 = NULL;
    if (!TEST_false(SSL_set1_echstore(s, es)))
        goto end;
    /* do this one before SSL_new to exercise a bit of init code */
    if (!TEST_true(SSL_CTX_ech_set1_outer_alpn_protos(ctx, alpns, alpns_len)))
        goto end;
    s = SSL_new(ctx);
    if (!TEST_true(SSL_set1_echstore(s, es)))
        goto end;
    if (!TEST_ptr(es1 = SSL_get1_echstore(s)))
        goto end;
    OSSL_ECHSTORE_free(es1);
    es1 = NULL;
    if (!TEST_true(SSL_ech_set1_server_names(s, inner, outer, 0))
        || !TEST_true(SSL_ech_set1_outer_server_name(s, outer, 0))
        || !TEST_true(SSL_ech_set1_outer_alpn_protos(s, alpns, alpns_len))
        || !TEST_true(SSL_ech_set1_grease_suite(s, gsuite))
        || !TEST_true(SSL_ech_set_grease_type(s, gtype))
        || !TEST_true(SSL_ech_get1_retry_config(s, &rc, &rclen))
        || !TEST_false(rclen)
        || !TEST_ptr_eq(rc, NULL))
        goto end;
    SSL_CTX_ech_set_callback(ctx, ech_test_cb);
    SSL_ech_set_callback(s, ech_test_cb);

    /* all good */
    rv = 1;
end:
    BIO_free_all(in);
    OSSL_ECHSTORE_free(es1);
    OSSL_ECHSTORE_free(es);
    OPENSSL_free(router);
    OPENSSL_free(rinner);
    SSL_CTX_free(ctx);
    SSL_free(s);
    return rv;
}

/*
 * Test boringssl compatibility API. We don't need exhaustive
 * tests here as this is a simple enough wrapper on things
 * tested elsewhere.
 */
static int ech_boring_compat(void)
{
    int rv = 0;
    SSL_CTX *ctx = NULL;
    SSL *s = NULL;

    if (!TEST_false(SSL_set1_ech_config_list(NULL, NULL, 0))
        || !TEST_ptr(ctx = SSL_CTX_new_ex(NULL, NULL, TLS_server_method()))
        || !TEST_ptr(s = SSL_new(ctx))
        || !TEST_true(SSL_set1_ech_config_list(s, NULL, 0))
        || !TEST_true(SSL_set1_ech_config_list(s, (uint8_t *)b64_pk1,
            sizeof(b64_pk1) - 1))
        || !TEST_true(SSL_set1_ech_config_list(s, (uint8_t *)bin_6_to_3,
            sizeof(bin_6_to_3)))
        /* test a fail */
        || !TEST_false(SSL_set1_ech_config_list(s, (uint8_t *)b64_pk1,
            sizeof(b64_pk1) - 2)))
        goto end;
    rv = 1;
end:
    SSL_CTX_free(ctx);
    SSL_free(s);
    return rv;
}

/*
 * Check whether various public_name values are good or bad according to
 * our RFC 9849 checker, which imposes some oddball restrictions on those.
 * Read section 6.1.7 of RFC 9849 for details.
 */
static int ech_bad_public_names(void)
{
    int rv = 0, i;
    OSSL_ECHSTORE *es = NULL;
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    const char *bad_names[] = {
        ".dot.", /* leading dot */
        "dot.", /* trailing dot */
        ".dot", /* check both, why not */
        /* a label > 62 chars (70 in this case) */
        "abcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghijabcdefghij.org",
        /* last label numeric */
        "last.one.is.numeric.456",
        "456",
        /* last label ascii-hex */
        "last.ah.0x123",
        "0x123"
    };
    const char *good_names[] = {
        "example.com",
        "0x123.stuff",
        "0x",
        "a-b.c",
        "example.com.c",
        "a.b.0x1234567890abcdefX",
        "a.b.1234567890Y"
    };

    if (!TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq)))
        goto end;
    for (i = 0; i != OSSL_NELEM(bad_names); i++) {
        if (verbose)
            TEST_info("checking bad name |%s|", bad_names[i]);
        if (!TEST_false(OSSL_ECHSTORE_new_config(es, 0xfe0d, 0, bad_names[i],
                hpke_suite))) {
            if (verbose)
                TEST_info("bad name |%s| erroneously accepted", bad_names[i]);
            goto end;
        }
    }
    for (i = 0; i != OSSL_NELEM(good_names); i++) {
        if (verbose)
            TEST_info("checking good name |%s|", good_names[i]);
        if (!TEST_true(OSSL_ECHSTORE_new_config(es, 0xfe0d, 0, good_names[i],
                hpke_suite))) {
            if (verbose)
                TEST_info("good name |%s| erroneously rejected", good_names[i]);
            goto end;
        }
    }
    rv = 1;
end:
    OSSL_ECHSTORE_free(es);
    return rv;
}

/* values that can be used in helper below */
#define OSSL_ECH_TEST_BASIC 0
#define OSSL_ECH_TEST_HRR 1
#define OSSL_ECH_TEST_EARLY 2
#define OSSL_ECH_TEST_CUSTOM 3
#define OSSL_ECH_TEST_ENOE 4 /* early + no-ech */
#define OSSL_ECH_TEST_CBS 5 /* test callbacks */
#define OSSL_ECH_TEST_V12 6 /* test TLSv1.2 */
#define OSSL_ECH_TEST_NO_INNER 7 /* test no inner SNI */
#define OSSL_ECH_TEST_CUSTOM_HRR 8 /* custom CH ext + HRR */
/* note: early-data is prohibited after HRR so no tests for that */

/*
 * @brief ECH roundtrip test helper
 * @param idx specifies which ciphersuite
 * @araam combo specifies which particular test we want to roundtrip
 * @return 1 for good, 0 for bad
 *
 * The idx input here is from 0..44 and is broken down into a
 * kem, kdf and aead. If you run in verbose more ("-v") then
 * there'll be a "Doing: ..." trace line that says which suite
 * is being tested in string form.
 *
 * The combo input is one of the #define'd OSSL_ECH_TEST_*
 * values above.
 */
static int test_ech_roundtrip_helper(int idx, int combo)
{
    int res = 0, kemind, kdfind, aeadind, kemsz, kdfsz, aeadsz;
    int clientstatus, serverstatus, server = 1, client = 0;
    unsigned int context;
    OSSL_ECHSTORE *es = NULL;
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    uint16_t ech_version = OSSL_ECH_CURRENT_VERSION;
    uint8_t max_name_length = 0;
    char *public_name = "example.com", suitestr[100];
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *cinner = NULL, *couter = NULL, *sinner = NULL, *souter = NULL;
    SSL_SESSION *sess = NULL;
    size_t written = 0, readbytes = 0;
    unsigned char ed[21], buf[1024];

    /* split idx into kemind, kdfind, aeadind */
    kemsz = OSSL_NELEM(kem_str_list);
    kdfsz = OSSL_NELEM(kdf_str_list);
    aeadsz = OSSL_NELEM(aead_str_list);
    kemind = (idx / (kdfsz * aeadsz)) % kemsz;
    kdfind = (idx / aeadsz) % kdfsz;
    aeadind = idx % aeadsz;
    /* initialise early data stuff, just in case */
    memset(ed, 'A', sizeof(ed));
    snprintf(suitestr, 100, "%s,%s,%s", kem_str_list[kemind],
        kdf_str_list[kdfind], aead_str_list[aeadind]);
    if (verbose)
        TEST_info("Doing: iter: %d, suite: %s", idx, suitestr);
    /*
     * Set a max name length just to exercise more code.
     * We may as well use the index, just to make it vary:-)
     */
    if (combo == OSSL_ECH_TEST_NO_INNER)
        max_name_length = (idx % 256);
    if (!TEST_true(OSSL_HPKE_str2suite(suitestr, &hpke_suite))
        || !TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_new_config(es, ech_version, max_name_length,
            public_name, hpke_suite))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    if (combo == OSSL_ECH_TEST_V12) {
        /* force client to TLSv1.2 and later fail as expected */
        if (!TEST_true(SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION)))
            goto end;
        if (!TEST_true(SSL_CTX_set_min_proto_version(cctx, TLS1_2_VERSION)))
            goto end;
    }
    if (combo == OSSL_ECH_TEST_EARLY || combo == OSSL_ECH_TEST_ENOE) {
        if (!TEST_true(SSL_CTX_set_options(sctx, SSL_OP_NO_ANTI_REPLAY))
            || !TEST_true(SSL_CTX_set_max_early_data(sctx,
                SSL3_RT_MAX_PLAIN_LENGTH))
            || !TEST_true(SSL_CTX_set_recv_max_early_data(sctx,
                SSL3_RT_MAX_PLAIN_LENGTH)))
            goto end;
    }
    if (combo == OSSL_ECH_TEST_CUSTOM || combo == OSSL_ECH_TEST_CUSTOM_HRR) {
        context = SSL_EXT_CLIENT_HELLO; /* add custom CH ext to client/server */
        if (!TEST_true(SSL_CTX_add_custom_ext(cctx, TEST_EXT_TYPE1, context,
                new_add_cb, new_free_cb,
                &client, new_parse_cb, &client))
            || !TEST_true(SSL_CTX_add_custom_ext(sctx, TEST_EXT_TYPE1, context,
                new_add_cb, new_free_cb,
                &server, new_parse_cb, &server))
            || !TEST_true(SSL_CTX_add_custom_ext(cctx, TEST_EXT_TYPE2, context,
                new_add_cb, NULL,
                &client, NULL, &client))
            || !TEST_true(SSL_CTX_add_custom_ext(sctx, TEST_EXT_TYPE2, context,
                new_add_cb, NULL,
                &server, NULL, &server)))
            goto end;
    }
    if (combo == OSSL_ECH_TEST_CBS) {
        SSL_CTX_ech_set_callback(sctx, ech_test_cb);
        SSL_CTX_set_client_hello_cb(sctx, ch_test_cb, NULL);
    }
    if (combo != OSSL_ECH_TEST_ENOE
        && !TEST_true(SSL_CTX_set1_echstore(cctx, es)))
        goto end;
    /* set callback for client, just to exercise code */
    SSL_CTX_ech_set_callback(cctx, ech_test_cb);
    if (!TEST_true(SSL_CTX_set1_echstore(sctx, es))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;
    if ((combo == OSSL_ECH_TEST_HRR || combo == OSSL_ECH_TEST_CUSTOM_HRR)
        && !TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
        goto end;
    if (combo != OSSL_ECH_TEST_NO_INNER
        && !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    if (combo == OSSL_ECH_TEST_V12) {
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
        res = 1;
        goto end;
    } else {
        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    }
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (verbose)
        TEST_info("client status %d, %s, %s", clientstatus, cinner, couter);
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (verbose)
        TEST_info("server status %d, %s, %s", serverstatus, sinner, souter);
    if (combo != OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    if (combo == OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(serverstatus, SSL_ECH_STATUS_NOT_TRIED))
        goto end;
    if (combo != OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    if (combo == OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(clientstatus, SSL_ECH_STATUS_NOT_CONFIGURED))
        goto end;
    if (combo == OSSL_ECH_TEST_CBS && !TEST_int_eq(ch_test_cb_ok, 1))
        goto end;
    /* client must have added TEST_EXT_TYPE1 to both inner ClientHellos */
    if (combo == OSSL_ECH_TEST_CUSTOM_HRR
        && !TEST_int_eq(client_ext1_adds, 2))
        goto end;
    /* all good */
    if (combo == OSSL_ECH_TEST_BASIC || combo == OSSL_ECH_TEST_HRR
        || combo == OSSL_ECH_TEST_CUSTOM || combo == OSSL_ECH_TEST_CBS
        || combo == OSSL_ECH_TEST_NO_INNER
        || combo == OSSL_ECH_TEST_CUSTOM_HRR) {
        res = 1;
        goto end;
    }
    /* continue for EARLY test */
    if (combo != OSSL_ECH_TEST_EARLY && combo != OSSL_ECH_TEST_ENOE)
        goto end;
    /* shutdown for start over */
    sess = SSL_get1_session(clientssl);
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    sinner = souter = cinner = couter = NULL;
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;
    /* second connection */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(SSL_write_early_data(clientssl, ed, sizeof(ed), &written))
        || !TEST_size_t_eq(written, sizeof(ed))
        || !TEST_int_eq(SSL_read_early_data(serverssl, buf, sizeof(buf),
                            &readbytes),
            SSL_READ_EARLY_DATA_SUCCESS)
        || !TEST_size_t_eq(written, readbytes))
        goto end;
    /*
     * Server should be able to write data, and client should be able to
     * read it.
     */
    if (!TEST_true(SSL_write_early_data(serverssl, ed, sizeof(ed), &written))
        || !TEST_size_t_eq(written, sizeof(ed))
        || !TEST_true(SSL_read_ex(clientssl, buf, sizeof(buf), &readbytes))
        || !TEST_mem_eq(buf, readbytes, ed, sizeof(ed)))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (verbose)
        TEST_info("client status %d, %s, %s", clientstatus, cinner, couter);
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (verbose)
        TEST_info("server status %d, %s, %s", serverstatus, sinner, souter);
    if (combo != OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    if (combo == OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(serverstatus, SSL_ECH_STATUS_NOT_TRIED))
        goto end;
    if (combo != OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    if (combo == OSSL_ECH_TEST_ENOE
        && !TEST_int_eq(clientstatus, SSL_ECH_STATUS_NOT_CONFIGURED))
        goto end;
    /* all good */
    res = 1;
end:
    OSSL_ECHSTORE_free(es);
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    SSL_SESSION_free(sess);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    ch_test_cb_ok = 0;
    client_ext1_adds = 0;
    return res;
}

/* Test roundtrip with ECH for any suite */
static int test_ech_suites(int idx)
{
    if (verbose)
        TEST_info("Doing: test_ech_suites");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_BASIC);
}

/* ECH with HRR for the given suite */
static int test_ech_hrr(int idx)
{
    if (verbose)
        TEST_info("Doing: test_ech_hrr");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_HRR);
}

/* ECH with no inner SNI for the given suite */
static int test_ech_no_inner(int idx)
{
    if (verbose)
        TEST_info("Doing: test_ech_no_inner");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_NO_INNER);
}

/* ECH with early data for the given suite */
static int test_ech_early(int idx)
{
    if (verbose)
        TEST_info("Doing: test_ech_early");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_EARLY);
}

/* Test a roundtrip with ECH, and a custom CH extension */
static int ech_custom_test(int idx)
{
    if (verbose)
        TEST_info("Doing: ech_custom_test");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_CUSTOM);
}

/* Test a roundtrip with ECH, custom CH extensions and HRR */
static int ech_custom_hrr_test(int idx)
{
    if (verbose)
        TEST_info("Doing: ech_custom_hrr_test");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_CUSTOM_HRR);
}

/* Test a roundtrip with No ECH, and early data */
static int ech_enoe_test(int idx)
{
    if (verbose)
        TEST_info("Doing: ech_no ech + early test ");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_ENOE);
}

/* Test a roundtrip with ECH, and callbacks */
static int ech_cb_test(int idx)
{
    if (verbose)
        TEST_info("Doing: ech + callbacks test ");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_CBS);
}

/* Test a roundtrip (fails) with ECH but a TLSv1.2 SSL_CTX */
static int ech_v12_test(int idx)
{
    if (verbose)
        TEST_info("Doing: ech TLSv1.2 test ");
    return test_ech_roundtrip_helper(idx, OSSL_ECH_TEST_V12);
}

/*
 * Test roundtrip with SNI/ALPN variations.
 * Inner and outer names can be supplied to SSL_CTX or SSL
 * connection via ECH APIs, and inner can be supplied via
 * the existing non-ECH API. We can specify that no outer
 * SNI at all be sent if we want. If an outer SNI value is
 * supplied via the ECH API then that over-rides the
 * public_name field from the ECHConfig, which in this
 * cases will be example.com. We have the option of setting
 * both inner, outer and no_outer setting via eiher:
 *
 * int SSL_ech_set1_server_names(SSL *s, const char *inner_name,
 *                               const char *outer_name, int no_outer);
 * int SSL_ech_set1_outer_server_name(SSL *s, const char *outer_name,
 *                                    int no_outer);
 *
 * So there's a bunch of cases to test, as usual we pick
 * between 'em using the idx parameter.
 *
 * idx : case
 * 0   : set no names via ECH APIs;
 *       set inner to inner.example.com non-ECH API
 *       expect public_name as outer
 * 1   : as for 0, but additionally:
 *       set NULL and "no_outer" via set_outer API
 * 2   : as for 1, but additionally:
 *       set non-NULL outer and "no_outer" via set_outer API
 * 3   : override outer via ECH API
 * 4   : like 1, but using set_server_names API
 * 5   : like 2, but using set_server_names API
 * 6   : like 3, but using set_server_names API
 * 7   : like 4, but overriding previous call to non-ECH SNI
 * 8   : like 5, but overriding previous call to non-ECH SNI
 * 9   : like 6, but overriding previous call to non-ECH SNI
 * 10  : like 7, but reversing call order
 * 11  : like 8, but reversing call order
 * 12  : like 9, but reversing call order
 * 13  : like 1, but with a NULL outer input to API
 *       that's a bit pointless as it's more or less a NO-OP
 *       but worth checking
 */
static int ech_in_out_test(int idx)
{
    int res = 0, cres = 0, sres = 0, clientstatus, serverstatus;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *non_ech_sni = "trad.server.example"; /* SNI set via non-ECH API */
    char *supplied_inner = "inner.server.example"; /* inner set via ECH API */
    char *supplied_outer = "outer.server.example"; /* outer set via ECH API */
    char *public_name = "front.server.example"; /* we know that's inside pem_kp2 */
    char *cinner = NULL, *couter = NULL, *sinner = NULL, *souter = NULL;
    unsigned char alpn_inner[] = { /* "inner, secret, http/1.1" */
        0x05, 0x69, 0x6e, 0x6e, 0x65, 0x72,
        0x06, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74,
        0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31
    };
    size_t alpn_inner_len = sizeof(alpn_inner);
    unsigned char alpn_outer[] = { /* "outer, public, h2" */
        0x05, 0x6f, 0x75, 0x74, 0x65, 0x72, 0x06, 0x70,
        0x75, 0x62, 0x6c, 0x69, 0x63, 0x02, 0x68, 0x32
    };
    size_t alpn_outer_len = sizeof(alpn_outer);
    char *expected_inner = NULL, *expected_outer = NULL;
    BIO *in = NULL;
    OSSL_ECHSTORE *es = NULL;

    /* make an OSSL_ECHSTORE for pem_kp2 */
    if ((in = BIO_new(BIO_s_mem())) == NULL
        || BIO_write(in, pem_kp2, (int)strlen(pem_kp2)) <= 0
        || !TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_FOR_RETRY))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set1_echstore(sctx, es))
        || !TEST_false(SSL_CTX_set_alpn_protos(cctx, alpn_inner,
            (unsigned int)alpn_inner_len))
        || !TEST_true(SSL_CTX_ech_set1_outer_alpn_protos(cctx, alpn_outer,
            alpn_outer_len))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set1_ech_config_list(clientssl,
            (unsigned char *)ec_kp2,
            ec_kp2len)))
        goto end;
    if (idx == 0) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = public_name;
    }
    if (idx == 1) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni))
            || !TEST_true(SSL_ech_set1_outer_server_name(clientssl, NULL, 1)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = NULL;
    }
    if (idx == 2) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni))
            || !TEST_true(SSL_ech_set1_outer_server_name(clientssl, "blah", 1)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = NULL;
    }
    if (idx == 3) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni))
            || !TEST_true(SSL_ech_set1_outer_server_name(clientssl,
                supplied_outer, 0))
            || !TEST_true(SSL_ech_set1_outer_alpn_protos(clientssl, alpn_outer,
                alpn_outer_len)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = supplied_outer;
    }
    if (idx == 4) {
        if (!TEST_true(SSL_ech_set1_server_names(clientssl,
                supplied_inner, NULL, 0)))
            goto end;
        expected_inner = supplied_inner;
        expected_outer = public_name;
    }
    if (idx == 5) {
        if (!TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                "blah", 1)))
            goto end;
        expected_inner = supplied_inner;
        expected_outer = NULL;
    }
    if (idx == 6) {
        if (!TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                supplied_outer, 0)))
            goto end;
        expected_inner = supplied_inner;
        expected_outer = supplied_outer;
    }
    if (idx == 7) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "blah"))
            || !TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                NULL, 0)))
            goto end;
        expected_inner = supplied_inner;
        expected_outer = public_name;
    }
    if (idx == 8) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "blah"))
            || !TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                "blah", 1)))
            goto end;
        expected_inner = supplied_inner;
        expected_outer = NULL;
    }
    if (idx == 9) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "blah"))
            || !TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                supplied_outer, 0)))
            goto end;
        expected_inner = supplied_inner;
        expected_outer = supplied_outer;
    }
    if (idx == 10) {
        if (!TEST_true(SSL_ech_set1_server_names(clientssl,
                supplied_inner, NULL, 0))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = public_name;
    }
    if (idx == 11) {
        if (!TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                "blah", 1))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = NULL;
    }
    if (idx == 12) {
        if (!TEST_true(SSL_ech_set1_server_names(clientssl, supplied_inner,
                supplied_outer, 0))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = supplied_outer;
    }
    if (idx == 13) {
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, non_ech_sni))
            || !TEST_true(SSL_ech_set1_outer_server_name(clientssl, NULL, 0)))
            goto end;
        expected_inner = non_ech_sni;
        expected_outer = public_name;
    }
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    SSL_set_verify_result(clientssl, X509_V_OK); /* override cert check */
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    cres = sres = 0; /* check result vs. expected */
    if ((expected_inner == NULL && cinner == NULL)
        || (expected_inner != NULL && cinner != NULL
            && strlen(expected_inner) == strlen(cinner)
            && strcmp(expected_inner, cinner) == 0))
        cres = 1;
    if (!TEST_int_eq(cres, 1))
        goto end;
    if ((expected_inner == NULL && sinner == NULL)
        || (expected_inner != NULL && sinner != NULL
            && strlen(expected_inner) == strlen(sinner)
            && strcmp(expected_inner, sinner) == 0))
        sres = 1;
    if (!TEST_int_eq(sres, 1))
        goto end;
    cres = sres = 0;
    if ((expected_outer == NULL && couter == NULL)
        || (expected_outer != NULL && couter != NULL
            && strlen(expected_outer) == strlen(couter)
            && strcmp(expected_outer, couter) == 0))
        cres = 1;
    if (!TEST_int_eq(cres, 1))
        goto end;
    if ((expected_outer == NULL && souter == NULL)
        || (expected_outer != NULL && souter != NULL
            && strlen(expected_outer) == strlen(souter)
            && strcmp(expected_outer, souter) == 0))
        sres = 1;
    if (!TEST_int_eq(sres, 1))
        goto end;
    res = 1; /* all good */
end:
    OSSL_ECHSTORE_free(es);
    BIO_free_all(in);
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/* ALPN callback selector for ech_alpn_in_out_test */
static const char *inneralpn = "inner";
static const char *outeralpn = "outer";
static int alpn_select_cb(SSL *ssl, const unsigned char **out,
    unsigned char *outlen, const unsigned char *in,
    unsigned int inlen, void *arg)
{
    unsigned int protlen = 0;
    const unsigned char *prot;

    for (prot = in; prot < in + inlen; prot += protlen) {
        protlen = *prot++;
        if (in + inlen < prot + protlen)
            return SSL_TLSEXT_ERR_NOACK;
        if (protlen == strlen(inneralpn)
            && memcmp(prot, inneralpn, protlen) == 0) {
            *out = prot;
            *outlen = protlen;
            return SSL_TLSEXT_ERR_OK;
        }
        if (protlen == strlen(outeralpn)
            && memcmp(prot, outeralpn, protlen) == 0) {
            *out = prot;
            *outlen = protlen;
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_NOACK;
}
/*
 * Test roundtrip with inner/outer ALPN variations and
 * ensure errors and retry-configs are handled properly.
 * There's a few cases to test, as usual we pick between
 * 'em using the idx parameter.
 *
 * idx : case
 * 0   : nominal operation, ECH success, set inner and outer alpns
 *       inner alpn used
 * 1   : bad ECHConfig, ECH required, outer alpn used and retry-configs
 *       provided and available
 * 2   : bad ECHConfig, ECH required, no outer alpn set (so we get
 *       inner) and retry-configs provided and available
 */
static int ech_alpn_in_out_test(int idx)
{
    int res = 0, clientstatus, serverstatus;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *supplied_inner = "inner.server.example"; /* inner set via ECH API */
    char *cinner = NULL, *couter = NULL, *sinner = NULL, *souter = NULL;
    unsigned char alpn_inner[] = { /* "inner, secret, http/1.1" */
        0x05, 0x69, 0x6e, 0x6e, 0x65, 0x72,
        0x06, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74,
        0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31
    };
    size_t alpn_inner_len = sizeof(alpn_inner);
    unsigned char alpn_outer[] = { /* "outer, public, h2" */
        0x05, 0x6f, 0x75, 0x74, 0x65, 0x72, 0x06, 0x70,
        0x75, 0x62, 0x6c, 0x69, 0x63, 0x02, 0x68, 0x32
    };
    size_t alpn_outer_len = sizeof(alpn_outer);
    const unsigned char *sel_alpn = NULL;
    unsigned int sel_alpn_len = 0;
    unsigned char *retryconfig = NULL;
    size_t retryconfiglen = 0;
    BIO *in = NULL;
    OSSL_ECHSTORE *es = NULL;

    /* set up client/server using pem_kp2 */
    if ((in = BIO_new(BIO_s_mem())) == NULL
        || BIO_write(in, pem_kp2, (int)strlen(pem_kp2)) <= 0
        || !TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_FOR_RETRY))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set1_echstore(sctx, es))
        || !TEST_false(SSL_CTX_set_alpn_protos(cctx, alpn_inner,
            (unsigned int)alpn_inner_len))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, supplied_inner)))
        goto end;
    /* for test 0 and 1, setup outer alpn, but not for test 2 */
    if (idx != 2 && !TEST_true(SSL_ech_set1_outer_alpn_protos(clientssl, alpn_outer, alpn_outer_len)))
        goto end;
    /* setup alpn callback for server */
    SSL_CTX_set_alpn_select_cb(sctx, alpn_select_cb, NULL);
    if (idx == 0) {
        /* set the correct ECHConfigList on client */
        if (!TEST_true(SSL_set1_ech_config_list(clientssl,
                (unsigned char *)ec_kp2, ec_kp2len)))
            goto end;
        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    }
    if (idx == 1 || idx == 2) {
        /* set the wrong ECHConfigList on client */
        if (!TEST_true(SSL_set1_ech_config_list(clientssl,
                (unsigned char *)ec_kp1, ec_kp1len)))
            goto end;
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_SSL))
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
                SSL_R_ECH_REQUIRED))
            goto end;
    }
    /* get ECH results */
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    SSL_set_verify_result(clientssl, X509_V_OK); /* override cert check */
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    /* check expected ECH and alpn results */
    SSL_get0_alpn_selected(clientssl, &sel_alpn, &sel_alpn_len);
    switch (idx) {
    case 0:
        if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS)
            || !TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS)
            || !TEST_mem_eq(sel_alpn, sel_alpn_len, inneralpn, strlen(inneralpn)))
            goto end;
        break;
    case 1:
        if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_GREASE)
            || !TEST_int_eq(clientstatus, SSL_ECH_STATUS_FAILED_ECH)
            || !TEST_mem_eq(sel_alpn, sel_alpn_len, outeralpn, strlen(outeralpn)))
            goto end;
        /* if that happened, we should get retry-configs */
        if (!TEST_true(SSL_ech_get1_retry_config(clientssl, &retryconfig,
                &retryconfiglen)))
            goto end;
        break;
    case 2:
        if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_GREASE)
            || !TEST_int_eq(clientstatus, SSL_ECH_STATUS_FAILED_ECH)
            || !TEST_mem_eq(sel_alpn, sel_alpn_len, inneralpn, strlen(inneralpn)))
            goto end;
        if (!TEST_true(SSL_ech_get1_retry_config(clientssl, &retryconfig,
                &retryconfiglen)))
            goto end;
        break;
    default:
        TEST_error("Should not get here");
        goto end;
    }
    res = 1; /* all good */
end:
    OSSL_ECHSTORE_free(es);
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    BIO_free_all(in);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    OPENSSL_free(retryconfig);
    return res;
}

/* Test roundtrip with GREASE'd ECH, then again with retry-config */
static int ech_grease_test(int idx)
{
    int res = 0, clientstatus, serverstatus;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *cinner = NULL, *couter = NULL, *sinner = NULL, *souter = NULL;
    unsigned char *retryconfig = NULL;
    size_t retryconfiglen = 0;
    X509_STORE *ch = NULL;
    OSSL_ECHSTORE *es = NULL;
    BIO *in;

    /* make OSSL_ECHSTORE vars for pem_kp2 */
    if ((in = BIO_new(BIO_s_mem())) == NULL
        || BIO_write(in, pem_kp2, (int)strlen(pem_kp2)) <= 0
        || !TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_FOR_RETRY)))
        goto end;
    if (idx == 2) {
        /*
         * In our third test iteration set various other ECH configs, to make
         * for a bigger retry-config. (It's ok that we set the same key pair
         * a few times here.)
         */
        BIO_free_all(in);
        in = NULL;
        if ((in = BIO_new(BIO_s_mem())) == NULL
            || BIO_write(in, pem_kp3, (int)strlen(pem_kp3)) <= 0
            || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_NO_RETRY)))
            goto end;
        BIO_free_all(in);
        in = NULL;
        if ((in = BIO_new(BIO_s_mem())) == NULL
            || BIO_write(in, pem_kp3, (int)strlen(pem_kp3)) <= 0
            || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_FOR_RETRY)))
            goto end;
        BIO_free_all(in);
        in = NULL;
        if ((in = BIO_new(BIO_s_mem())) == NULL
            || BIO_write(in, pem_kp3, (int)strlen(pem_kp3)) <= 0
            || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_NO_RETRY)))
            goto end;
    }
    BIO_free_all(in);
    in = NULL;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    if (!TEST_true(SSL_CTX_set1_echstore(sctx, es)))
        goto end;

    /* set the client GREASE flag via SSL_CTX 1st time, and via SSL* 2nd */
    if (idx == 0 && !TEST_true(SSL_CTX_set_options(cctx, SSL_OP_ECH_GREASE)))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;
    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "back.server.example")))
        goto end;

    /* set the GREASE flag via SSL_CTX 1st time, and via SSL* 2nd & 3rd */
    if (idx >= 1 && !TEST_true(SSL_set_options(clientssl, SSL_OP_ECH_GREASE)))
        goto end;
    /* 3rd time, fail to set a bad grease suite, then set a good one */
    if (idx == 2 && !TEST_false(SSL_ech_set1_grease_suite(clientssl, "notanhpkesuite")))
        goto end;
    if (idx == 2 && !TEST_true(SSL_ech_set1_grease_suite(clientssl, "x25519,hkdf-sha384,aes-256-gcm")))
        goto end;
    /* for 4th test, set a real but wrong ECHConfig which'll override GREASE setting */
    if (idx == 3) {
        if (!TEST_true(SSL_set1_ech_config_list(clientssl, (unsigned char *)ec_kp1,
                ec_kp1len)))
            goto end;
        /* real but wrong => failure, due to ECH */
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_R_ECH_REQUIRED)))
            goto end;
    } else {
        /* asked for GREASE => should work */
        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    }
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (verbose)
        TEST_info("ech_grease_test: server status %d, %s, %s",
            serverstatus, sinner, souter);
    if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_GREASE))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (verbose)
        TEST_info("ech_grease_test: client status %d, %s, %s",
            clientstatus, cinner, couter);
    if (idx != 3 && !TEST_int_eq(clientstatus, SSL_ECH_STATUS_GREASE_ECH))
        goto end;
    if (idx == 3 && !TEST_int_eq(clientstatus, SSL_ECH_STATUS_FAILED_ECH))
        goto end;
    if (!TEST_true(SSL_ech_get1_retry_config(clientssl, &retryconfig,
            &retryconfiglen)))
        goto end;
    if (!TEST_ptr(retryconfig))
        goto end;
    if (!TEST_int_ne((int)retryconfiglen, 0))
        goto end;
    if (verbose)
        TEST_info("ech_grease_test: retryconfglen: %zu\n", retryconfiglen);
    /* we kow the sizes to expect as the configs are hard-coded above */
    if (idx == 2 && !TEST_size_t_eq(retryconfiglen, 141))
        goto end;
    if (idx < 2 && !TEST_size_t_eq(retryconfiglen, 73))
        goto end;
    /* cleanup */
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    sinner = souter = cinner = couter = NULL;
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    /* second connection */
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;
    /* setting an ECHConfig should over-ride GREASE flag */
    if (!TEST_true(SSL_set1_ech_config_list(clientssl, retryconfig,
            retryconfiglen)))
        goto end;
    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (verbose)
        TEST_info("server status %d, %s, %s", serverstatus, sinner, souter);
    if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (verbose)
        TEST_info("client status %d, %s, %s", clientstatus, cinner, couter);
    if (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    /* 3rd connection - this time grease+HRR which had a late fail */
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    sinner = souter = cinner = couter = NULL;
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
            &clientssl, NULL, NULL)))
        goto end;
    /* force ECH+HRR */
    if (!TEST_true(SSL_set_options(clientssl, SSL_OP_ECH_GREASE)))
        goto end;
    /* setting an ECHConfig should over-ride GREASE flag */
    if (!TEST_true(SSL_set1_ech_config_list(clientssl, retryconfig,
            retryconfiglen)))
        goto end;
    if (!TEST_true(SSL_set1_groups_list(serverssl, "P-384")))
        goto end;
    if (!TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (verbose)
        TEST_info("server status %d, %s, %s", serverstatus, sinner, souter);
    if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (verbose)
        TEST_info("client status %d, %s, %s", clientstatus, cinner, couter);
    if (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    /* all good */
    res = 1;
end:
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    OPENSSL_free(retryconfig);
    SSL_free(clientssl);
    SSL_free(serverssl);
    X509_STORE_free(ch);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    OSSL_ECHSTORE_free(es);
    BIO_free_all(in);
    return res;
}

/* Common authenticated setup for rejection and connection-reuse tests. */
static int ech_identity_make_ctxs(SSL_CTX **sctx, SSL_CTX **cctx,
    OSSL_ECHSTORE **es, const char *pem)
{
    BIO *in = NULL;
    int ok = 0;

    if (!TEST_ptr(in = BIO_new_mem_buf(pem, (int)strlen(pem)))
        || !TEST_ptr(*es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_int_eq(OSSL_ECHSTORE_read_pem(*es, in, OSSL_ECH_FOR_RETRY), 1)
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            sctx, cctx, cert, privkey))
        || !TEST_true(SSL_CTX_load_verify_locations(*cctx, rootcert, NULL))
        || !TEST_true(SSL_CTX_set1_echstore(*sctx, *es)))
        goto end;
    ok = 1;
end:
    BIO_free(in);
    return ok;
}

static int ech_reject_public_name_calls;

static int ech_reject_public_name(const char *name, size_t len)
{
    static const char public_name[] = "front.server.example";

    ech_reject_public_name_calls++;
    return len != sizeof(public_name) - 1 || memcmp(name, public_name, len) != 0;
}

/* Verify the effective constraint, including after WANT_RETRY_VERIFY. */
static int ech_verify_retry(X509_STORE_CTX *ctx, void *arg)
{
    static const char public_name[] = "front.server.example";
    static const char origin[] = "back.unique.example";
    int *calls = arg;
    SSL *ssl = X509_STORE_CTX_get_ex_data(ctx,
        SSL_get_ex_data_X509_STORE_CTX_idx());
    const char *effective = X509_VERIFY_PARAM_get0_host(
        X509_STORE_CTX_get0_param(ctx), 0);
    const char *configured;

    if (!TEST_ptr(ssl))
        return 0;
    configured = X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl), 0);
    /* Compare reference identifiers using the known input lengths. */
    if (!TEST_ptr(effective)
        || !TEST_mem_eq(effective, sizeof(public_name) - 1,
            public_name, sizeof(public_name) - 1)
        || !TEST_ptr(configured)
        || !TEST_mem_eq(configured, sizeof(origin) - 1,
            origin, sizeof(origin) - 1)
        || !TEST_int_eq(X509_verify_cert(ctx), 1)) {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    if (++*calls == 1)
        return SSL_set_retry_verify(ssl);
    return 1;
}

/*
 * Rejection authenticates the public name, preserving configured DNS names:
 * 0-2 single/multiple/empty lists; 3-4 context inheritance/SSL_set1_param;
 * 5 invalid public name; 6 accepted ECH with an invalid origin;
 * 7-8 public name setup failure with/without verification;
 * 9 verification retry; 10 accepted ECH; 11-12 GREASE/plain controls;
 * 13 no outer SNI.
 */
static int test_ech_verify_dnsname(int idx)
{
    int res = 0, calls = 0;
    int reason = SSL_R_ECH_REQUIRED;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *sctx = NULL, *cctx = NULL;
    SSL *serverssl = NULL, *clientssl = NULL;
    X509_VERIFY_PARAM *source = NULL, *param;
    const char *dns = "back.unique.example";
    const char *dns2 = idx == 1 ? "other.unique.example" : NULL;
    const char *host;
    char *inner = NULL, *outer = NULL;
    unsigned char *retry = NULL;
    size_t retrylen = 0;

    if (idx == 2)
        dns = NULL;
    else if (idx == 5 || idx == 10)
        dns = "back.server.example";
    if (!ech_identity_make_ctxs(&sctx, &cctx, &es,
            idx == 6 || idx == 10 ? pem_kp2 : pem_kp1))
        goto end;
    if (idx == 3
        && !TEST_true(X509_VERIFY_PARAM_set1_host(SSL_CTX_get0_param(cctx),
            dns, 0)))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl,
            "back.server.example")))
        goto end;
    if (idx == 11) {
        SSL_set_options(clientssl, SSL_OP_ECH_GREASE);
    } else if (idx != 12
        && !TEST_true(SSL_set1_ech_config_list(clientssl,
            (const unsigned char *)ec_kp2, ec_kp2len))) {
        goto end;
    }
    if (idx == 4) {
        if (!TEST_ptr(source = X509_VERIFY_PARAM_new())
            || !TEST_true(X509_VERIFY_PARAM_set1_host(source, dns, 0))
            || !TEST_true(SSL_set1_param(clientssl, source)))
            goto end;
    } else if (idx != 3 && !TEST_true(SSL_set1_dnsname(clientssl, dns))) {
        goto end;
    }
    if (dns2 != NULL && !TEST_true(SSL_add1_dnsname(clientssl, dns2)))
        goto end;
    param = SSL_get0_param(clientssl);
    SSL_set_verify(clientssl, idx == 8 ? SSL_VERIFY_NONE : SSL_VERIFY_PEER,
        NULL);
    if (idx == 5
        && !TEST_true(SSL_ech_set1_outer_server_name(clientssl,
            "front.unique.example", 0)))
        goto end;
    if (idx == 13
        && !TEST_true(SSL_ech_set1_outer_server_name(clientssl, NULL, 1)))
        goto end;
    if (idx == 5 || idx == 6 || idx == 11 || idx == 12)
        reason = SSL_R_CERTIFICATE_VERIFY_FAILED;
    if (idx == 7 || idx == 8) {
        reason = ERR_R_INTERNAL_ERROR;
        ech_reject_public_name_calls = 0;
        X509_VERIFY_PARAM_set1_host_input_validation(param, ech_reject_public_name);
    }
    if (idx == 9) {
        SSL_CTX_set_cert_verify_callback(cctx, ech_verify_retry, &calls);
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_WANT_RETRY_VERIFY))
            || !TEST_int_eq(calls, 1)
            /*
             * Changing next-connection configuration must not change the
             * public name constraint when this verification is retried.
             */
            || !TEST_true(SSL_ech_set1_outer_server_name(clientssl,
                "front.unique.example", 0)))
            goto end;
    }
    ERR_clear_error();
    if (idx == 10) {
        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE)))
            goto end;
    } else {
        if (!TEST_false(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_SSL))
            || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()), reason))
            goto end;
        /* No retry configs were received for accepted ECH or plain TLS. */
        if (reason != SSL_R_ECH_REQUIRED && idx != 6 && idx != 12
            && (!TEST_false(SSL_ech_get1_retry_config(clientssl,
                    &retry, &retrylen))
                || !TEST_ptr_null(retry)
                || !TEST_size_t_eq(retrylen, 0)))
            goto end;
    }
    if (idx == 7 || idx == 8) {
        if (!TEST_int_gt(ech_reject_public_name_calls, 0)
            || !TEST_long_eq(SSL_get_verify_result(clientssl),
                X509_V_ERR_UNSPECIFIED)
            || !TEST_int_eq(SSL_ech_get1_status(clientssl, &inner, &outer),
                SSL_ECH_STATUS_FAILED_ECH_BAD_NAME))
            goto end;
    }
    if (idx == 9 && !TEST_int_eq(calls, 2))
        goto end;
    if ((idx == 5 || idx == 6 || idx == 11 || idx == 12)
        && !TEST_int_eq(SSL_get_verify_result(clientssl),
            X509_V_ERR_HOSTNAME_MISMATCH))
        goto end;
    if (!TEST_ptr_eq(param, SSL_get0_param(clientssl)))
        goto end;
    host = X509_VERIFY_PARAM_get0_host(param, 0);
    if (dns == NULL) {
        if (!TEST_ptr_null(host))
            goto end;
    } else if (!TEST_ptr(host)
        || !TEST_mem_eq(host, strlen(dns), dns, strlen(dns))) {
        goto end;
    }
    host = X509_VERIFY_PARAM_get0_host(param, 1);
    if (dns2 == NULL) {
        if (!TEST_ptr_null(host))
            goto end;
    } else if (!TEST_ptr(host)
        || !TEST_mem_eq(host, strlen(dns2), dns2, strlen(dns2))
        || !TEST_ptr_null(X509_VERIFY_PARAM_get0_host(param, 2))) {
        goto end;
    }
    res = 1;
end:
    OPENSSL_free(inner);
    OPENSSL_free(outer);
    OPENSSL_free(retry);
    X509_VERIFY_PARAM_free(source);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    OSSL_ECHSTORE_free(es);
    return res;
}

/*
 * Regression tests for ECH per-handshake state reset at SSL_clear() time
 * (ossl_ech_conn_reset_handshake(), called from
 * ossl_ssl_connection_reset(), which runs on explicit SSL_clear() and
 * implicitly at handshake start).
 */

/*
 * Minimal ClientHello capture/parse helper: records whether the outgoing
 * ClientHello carried an ECH (or ECH-GREASE) extension of a given type and,
 * if so, the kdf/aead/config_id/enc fields it contained.
 */
typedef struct ech_ch_capture_st {
    int seen; /* an extension of the wanted type was found */
    int parse_error; /* malformed ClientHello or extension */
    int sni_seen;
    unsigned char alpn[32]; /* enough for the ALPN lists used by these tests */
    size_t alpn_len;
    uint16_t kdf_id;
    uint16_t aead_id;
    uint8_t config_id;
    unsigned char enc[256]; /* big enough for any HPKE enc we produce */
    size_t enc_len;
    size_t payload_len;
    uint16_t wanted_type; /* extension type to look for */
} ECH_CH_CAPTURE;

/*
 * Values mirrored from ssl/ech/ech_local.h (not included here): the
 * legacy_version length in a ClientHello and the ECHClientHelloType
 * value for an outer CH.
 */
#define ECH_TEST_CLIENT_VERSION_LEN 2
#define ECH_TEST_OUTER_CH_TYPE 0

static int ech_parse_ch_for_ech(const unsigned char *buf, size_t len,
    ECH_CH_CAPTURE *out)
{
    PACKET pkt, session, ciphers, compression, exts, ext_data, alpn, enc, payload;
    unsigned int etype = 0, tmp = 0;

    if (buf == NULL || out == NULL
        || !PACKET_buf_init(&pkt, buf, len)
        || !PACKET_forward(&pkt, SSL3_HM_HEADER_LENGTH)
        || !PACKET_forward(&pkt, ECH_TEST_CLIENT_VERSION_LEN + SSL3_RANDOM_SIZE)
        || !PACKET_get_length_prefixed_1(&pkt, &session)
        || !PACKET_get_length_prefixed_2(&pkt, &ciphers)
        || !PACKET_get_length_prefixed_1(&pkt, &compression)
        || !PACKET_as_length_prefixed_2(&pkt, &exts))
        return 0;

    while (PACKET_remaining(&exts) > 0) {
        if (!PACKET_get_net_2(&exts, &etype)
            || !PACKET_get_length_prefixed_2(&exts, &ext_data))
            return 0;
        if (etype == TLSEXT_TYPE_server_name)
            out->sni_seen = 1;
        if (etype == TLSEXT_TYPE_application_layer_protocol_negotiation) {
            if (!PACKET_as_length_prefixed_2(&ext_data, &alpn))
                return 0;
            out->alpn_len = PACKET_remaining(&alpn);
            if (out->alpn_len > sizeof(out->alpn)
                || !PACKET_copy_bytes(&alpn, out->alpn, out->alpn_len))
                return 0;
        }
        if (etype != out->wanted_type)
            continue;
        if (!PACKET_get_1(&ext_data, &tmp) || tmp != ECH_TEST_OUTER_CH_TYPE
            || !PACKET_get_net_2(&ext_data, &tmp))
            return 0;
        out->kdf_id = tmp;
        if (!PACKET_get_net_2(&ext_data, &tmp))
            return 0;
        out->aead_id = tmp;
        if (!PACKET_get_1(&ext_data, &tmp))
            return 0;
        out->config_id = (uint8_t)tmp;
        if (!PACKET_get_length_prefixed_2(&ext_data, &enc)
            || !PACKET_get_length_prefixed_2(&ext_data, &payload)
            || PACKET_remaining(&ext_data) != 0)
            return 0;
        out->enc_len = PACKET_remaining(&enc);
        out->payload_len = PACKET_remaining(&payload);
        if (out->enc_len > sizeof(out->enc))
            return 0;
        if (out->enc_len > 0
            && !PACKET_copy_bytes(&enc, out->enc, out->enc_len))
            return 0;
        out->seen = 1;
    }

    /* A ClientHello without the wanted extension is valid. */
    return 1;
}

static void ech_ch_capture_msg_cb(int write_p, int version, int content_type,
    const void *buf, size_t len, SSL *ssl, void *arg)
{
    const unsigned char *p = buf;
    ECH_CH_CAPTURE *cap = arg;

    if (write_p != 1 || content_type != SSL3_RT_HANDSHAKE
        || len < SSL3_HM_HEADER_LENGTH || p[0] != SSL3_MT_CLIENT_HELLO
        || cap == NULL || cap->seen)
        return;

    if (!ech_parse_ch_for_ech(p, len, cap))
        cap->parse_error = 1;
}

/* make a TLS 1.3 server/client ctx pair, optionally ECH-enabled via es */
static int ech_clear_make_ctxs(SSL_CTX **sctx, SSL_CTX **cctx,
    OSSL_ECHSTORE *es)
{
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            sctx, cctx, cert, privkey)))
        return 0;
    if (es != NULL
        && (!TEST_true(SSL_CTX_set1_echstore(*sctx, es))
            || !TEST_true(SSL_CTX_set1_echstore(*cctx, es))))
        return 0;
    return 1;
}

/* make an ECH store holding one freshly generated config for public_name */
static int ech_clear_make_store(OSSL_ECHSTORE **es, const char *public_name)
{
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;

    if (!TEST_ptr(*es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_new_config(*es, OSSL_ECH_CURRENT_VERSION,
            0, public_name, hpke_suite)))
        return 0;
    return 1;
}

/* Count ClientHellos to distinguish HRR from a new connection. */
static int hrr_ch_count = 0;
static int hrr_ech_count = 0;
static int ech_clear_hrr_cb(SSL *ssl, int *al, void *arg)
{
    const unsigned char *pos;
    size_t remaining;

    hrr_ch_count++;
    if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_ech, &pos, &remaining))
        hrr_ech_count++;
    return 1;
}

static int ech_clear_callback_count;

static unsigned int ech_clear_callback(SSL *ssl, const char *str)
{
    ech_clear_callback_count++;
    return 1;
}

/*
 * Reuse a client after ECH. Iteration 0 drops the store; iteration 1 starts
 * with HRR, then resumes without HRR across explicit and implicit reset.
 * Capture the first ClientHello's enc to check freshness across connections.
 */
static int test_ech_ssl_clear_client_reuse(int idx)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    ECH_CH_CAPTURE cap1, cap2, cap3;
    char *sni = NULL, *outer = NULL;

    if (!ech_clear_make_store(&es, "example.com")
        || !ech_clear_make_ctxs(&sctx, &cctx, es)
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;

    SSL_CTX_set_client_hello_cb(sctx, ech_clear_hrr_cb, NULL);
    hrr_ch_count = hrr_ech_count = 0;
    if (idx == 1
        && (!TEST_true(SSL_set1_groups_list(serverssl, "P-384"))
            || !TEST_true(SSL_set1_groups_list(clientssl,
                "X25519:P-256:P-384"))
            || !TEST_true(SSL_ech_set1_outer_server_name(clientssl, NULL, 1))
            || !TEST_int_eq(SSL_set_alpn_protos(clientssl,
                                (const unsigned char *)"\002h2", 3),
                0)
            || !TEST_true(SSL_ech_set1_outer_alpn_protos(clientssl,
                (const unsigned char *)"\005outer", 6))))
        goto end;
    ech_clear_callback_count = 0;
    SSL_ech_set_callback(clientssl, ech_clear_callback);

    memset(&cap1, 0, sizeof(cap1));
    cap1.wanted_type = TLSEXT_TYPE_ech;
    SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &cap1);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(cap1.seen)
        || !TEST_false(cap1.parse_error)
        || !TEST_size_t_ne(cap1.enc_len, 0)
        || !TEST_int_eq(hrr_ch_count, idx + 1)
        || !TEST_int_eq(hrr_ech_count, idx + 1)
        || (idx == 0 && !TEST_int_eq(ech_clear_callback_count, 1))
        || (idx == 1
            && (!TEST_false(cap1.sni_seen)
                || !TEST_mem_eq(cap1.alpn, cap1.alpn_len, "\005outer", 6))))
        goto end;
    SSL_set_verify_result(clientssl, X509_V_OK);
    if (!TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_SUCCESS))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;

    if (idx == 0) {
        /* dropping the store must turn the next handshake into plain TLS */
        SSL_free(serverssl);
        serverssl = NULL;
        memset(&cap2, 0, sizeof(cap2));
        cap2.wanted_type = TLSEXT_TYPE_ech;
        if (!TEST_true(SSL_clear(clientssl))
            || !TEST_true(SSL_set1_echstore(clientssl, NULL))
            || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl,
                &clientssl, NULL, NULL))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl,
                "server.example")))
            goto end;
        SSL_set_msg_callback_arg(clientssl, &cap2);
        if (!TEST_true(create_ssl_connection(serverssl, clientssl,
                SSL_ERROR_NONE))
            || !TEST_false(cap2.seen)
            || !TEST_false(cap2.parse_error))
            goto end;
        res = 1;
        goto end;
    }

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    serverssl = NULL;

    /* explicit clear, retained session; count callbacks on the new connection */
    ech_clear_callback_count = 0;
    memset(&cap2, 0, sizeof(cap2));
    cap2.wanted_type = TLSEXT_TYPE_ech;
    if (!TEST_true(SSL_clear(clientssl))
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_NOT_TRIED)
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;
    SSL_set_msg_callback_arg(clientssl, &cap2);
    hrr_ch_count = hrr_ech_count = 0;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_int_eq(hrr_ch_count, 1)
        || !TEST_int_eq(hrr_ech_count, 1)
        || !TEST_int_eq(ech_clear_callback_count, 1)
        || !TEST_false(cap2.sni_seen)
        || !TEST_mem_eq(cap2.alpn, cap2.alpn_len, "\005outer", 6)
        || !TEST_true(cap2.seen)
        || !TEST_false(cap2.parse_error)
        || !TEST_true(cap1.enc_len != cap2.enc_len
            || memcmp(cap1.enc, cap2.enc, cap1.enc_len) != 0))
        goto end;
    SSL_set_verify_result(clientssl, X509_V_OK);
    if (!TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_SUCCESS))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    serverssl = NULL;

    /* implicit clear through SSL_set_connect_state(), retained session */
    memset(&cap3, 0, sizeof(cap3));
    cap3.wanted_type = TLSEXT_TYPE_ech;
    SSL_set_connect_state(clientssl);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    SSL_set_msg_callback_arg(clientssl, &cap3);
    hrr_ch_count = hrr_ech_count = 0;
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl))
        || !TEST_int_eq(hrr_ch_count, 1)
        || !TEST_int_eq(hrr_ech_count, 1)
        || !TEST_int_eq(ech_clear_callback_count, 2)
        || !TEST_false(cap3.sni_seen)
        || !TEST_mem_eq(cap3.alpn, cap3.alpn_len, "\005outer", 6)
        || !TEST_true(cap3.seen)
        || !TEST_false(cap3.parse_error)
        || !TEST_true(cap2.enc_len != cap3.enc_len
            || memcmp(cap2.enc, cap3.enc, cap2.enc_len) != 0))
        goto end;

    res = 1;
end:
    OPENSSL_free(sni);
    OPENSSL_free(outer);
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/*
 * Outer ALPN is application configuration, with no cached derived value.
 * Exercise explicit (even idx) and implicit (odd idx) resets for:
 * 0-1: an inherited override, unaffected by later SSL_CTX changes;
 * 2-3: no override, following changes to the ordinary ALPN list;
 * 4-5: a removed override, falling back to the current ordinary ALPN list.
 */
static int test_ech_ssl_clear_alpn(int idx)
{
    static const unsigned char alpn1[] = "\002h2";
    static const unsigned char alpn2[] = "\010http/1.1";
    static const unsigned char outer_alpn[] = "\005outer";
    int res = 0, i, scenario = idx / 2;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    ECH_CH_CAPTURE cap;
    const unsigned char *expected = scenario == 1 ? alpn1 : outer_alpn;
    size_t expected_len = scenario == 1 ? sizeof(alpn1) - 1 : sizeof(outer_alpn) - 1;

    if (!ech_clear_make_store(&es, "example.com")
        || !ech_clear_make_ctxs(&sctx, &cctx, es)
        || (scenario == 0
            && !TEST_true(SSL_CTX_ech_set1_outer_alpn_protos(cctx,
                outer_alpn, sizeof(outer_alpn) - 1))))
        goto end;

    for (i = 0; i < 2; i++) {
        if (i != 0) {
            if (scenario == 0) {
                /* The existing SSL keeps the list it originally inherited. */
                if (!TEST_true(SSL_CTX_ech_set1_outer_alpn_protos(cctx,
                        alpn2, sizeof(alpn2) - 1)))
                    goto end;
            } else {
                if (!TEST_int_eq(SSL_set_alpn_protos(clientssl,
                                     alpn2, sizeof(alpn2) - 1),
                        0)
                    || (scenario == 2
                        && !TEST_true(SSL_ech_set1_outer_alpn_protos(clientssl,
                            NULL, 0))))
                    goto end;
                expected = alpn2;
                expected_len = sizeof(alpn2) - 1;
            }
            if (idx % 2 != 0) {
                SSL_set_connect_state(clientssl);
            } else if (!TEST_true(SSL_clear(clientssl))) {
                goto end;
            }
        }
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                NULL, NULL))
            || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
            goto end;
        if (i == 0
            && (!TEST_int_eq(SSL_set_alpn_protos(clientssl,
                                 alpn1, sizeof(alpn1) - 1),
                    0)
                || (scenario == 2
                    && !TEST_true(SSL_ech_set1_outer_alpn_protos(clientssl,
                        outer_alpn, sizeof(outer_alpn) - 1)))))
            goto end;

        memset(&cap, 0, sizeof(cap));
        cap.wanted_type = TLSEXT_TYPE_ech;
        SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
        SSL_set_msg_callback_arg(clientssl, &cap);
        if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
            || !TEST_true(cap.seen)
            || !TEST_false(cap.parse_error)
            || !TEST_mem_eq(cap.alpn, cap.alpn_len, expected, expected_len))
            goto end;
        SSL_shutdown(clientssl);
        SSL_shutdown(serverssl);
        SSL_free(serverssl);
        serverssl = NULL;
    }

    res = 1;
end:
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/*
 * Reuse a server after ECH with a plain/ECH client (0/1), or after GREASE
 * with a plain client forced through HRR (2).
 */
static int test_ech_ssl_clear_server_reuse(int idx)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *sni = NULL, *outer = NULL;

    if (!ech_clear_make_store(&es, "example.com")
        || !ech_clear_make_ctxs(&sctx, &cctx, es)
        || (idx == 2 && !TEST_true(SSL_CTX_set1_echstore(cctx, NULL)))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        || (idx == 2 && !TEST_true(SSL_ech_set1_grease_suite(clientssl, "x25519,hkdf-sha256,aes-128-gcm")))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    SSL_free(clientssl);
    clientssl = NULL;

    if (!TEST_true(SSL_CTX_set1_echstore(cctx, idx == 1 ? es : NULL))
        || !TEST_true(SSL_clear(serverssl))
        || !TEST_int_eq(SSL_ech_get1_status(serverssl, &sni, &outer),
            SSL_ECH_STATUS_NOT_TRIED)
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    if (idx != 0
        && !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    SSL_CTX_set_client_hello_cb(sctx, ech_clear_hrr_cb, NULL);
    hrr_ch_count = hrr_ech_count = 0;
    if (idx == 2
        && (!TEST_true(SSL_set1_groups_list(clientssl, "X25519:P-256:P-384"))
            || !TEST_true(SSL_set1_groups_list(serverssl, "P-384"))))
        goto end;
    ERR_clear_error();
    if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
        || !TEST_int_eq(hrr_ch_count, idx == 2 ? 2 : 1)
        || !TEST_int_eq(hrr_ech_count, idx == 1 ? 1 : 0))
        goto end;
    if (idx == 1) {
        SSL_set_verify_result(clientssl, X509_V_OK);
        if (!TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
                SSL_ECH_STATUS_SUCCESS))
            goto end;
    }
    res = 1;
end:
    OPENSSL_free(sni);
    OPENSSL_free(outer);
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/* Fresh per-connection ECH opt-outs must leave a plain first handshake. */
static int test_ech_ssl_clear_fresh_config(int idx)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    ECH_CH_CAPTURE cap;

    if (idx < 2 && !ech_clear_make_store(&es, "example.com"))
        goto end;
    if (!ech_clear_make_ctxs(&sctx, &cctx, es)
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    if ((idx == 0 && !TEST_true(SSL_set1_echstore(clientssl, NULL)))
        || (idx == 1
            && !TEST_true(SSL_set1_ech_config_list(clientssl, NULL, 0)))
        || (idx == 2
            && !TEST_true(SSL_ech_set1_outer_server_name(clientssl,
                "example.com", 0)))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;

    memset(&cap, 0, sizeof(cap));
    cap.wanted_type = TLSEXT_TYPE_ech;
    SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &cap);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(cap.seen)
        || !TEST_false(cap.parse_error))
        goto end;

    res = 1;
end:
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/*
 * Application-configured GREASE settings (SSL_ech_set1_grease_suite() and
 * SSL_ech_set_grease_type()) must survive both the implicit handshake-start
 * reset and an explicit SSL_clear(): they are configuration, not
 * per-handshake run-state.  The first connection below exercises the
 * implicit reset (state_machine() calls SSL_clear() after the setters), the
 * second exercises an explicit SSL_clear().
 */
static int test_ech_ssl_clear_grease_persist(void)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    ECH_CH_CAPTURE cap;
    char *sni = NULL, *outer = NULL;

    memset(&cap, 0, sizeof(cap));
    cap.wanted_type = TLSEXT_TYPE_ech;
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_ech_set1_grease_suite(clientssl,
            "x25519,hkdf-sha384,aes-256-gcm"))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;

    /* connection 1: GREASE must be emitted despite the implicit reset */
    SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &cap);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(cap.seen)
        || !TEST_false(cap.parse_error)
        || !TEST_uint_eq(cap.kdf_id, OSSL_HPKE_KDF_ID_HKDF_SHA384)
        || !TEST_uint_eq(cap.aead_id, OSSL_HPKE_AEAD_ID_AES_GCM_256)
        || !TEST_size_t_ne(cap.enc_len, 0)
        || !TEST_size_t_ne(cap.payload_len, 0)
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_GREASE))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;

    /* explicit SSL_clear(), then require GREASE with the same suite again */
    SSL_free(serverssl);
    serverssl = NULL;
    memset(&cap, 0, sizeof(cap));
    cap.wanted_type = TLSEXT_TYPE_ech;
    if (!TEST_true(SSL_clear(clientssl))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &cap);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(cap.seen)
        || !TEST_false(cap.parse_error)
        || !TEST_uint_eq(cap.kdf_id, OSSL_HPKE_KDF_ID_HKDF_SHA384)
        || !TEST_uint_eq(cap.aead_id, OSSL_HPKE_AEAD_ID_AES_GCM_256)
        || !TEST_size_t_ne(cap.enc_len, 0)
        || !TEST_size_t_ne(cap.payload_len, 0)
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_GREASE))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;

    /* a configured GREASE type must survive SSL_clear() too */
    SSL_free(serverssl);
    serverssl = NULL;
    memset(&cap, 0, sizeof(cap));
    cap.wanted_type = 0x0A0A; /* GREASE value per RFC 8701 */
    if (!TEST_true(SSL_ech_set_grease_type(clientssl, 0x0A0A))
        || !TEST_true(SSL_clear(clientssl))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &cap);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(cap.seen)
        || !TEST_false(cap.parse_error)
        || !TEST_uint_eq(cap.kdf_id, OSSL_HPKE_KDF_ID_HKDF_SHA384)
        || !TEST_uint_eq(cap.aead_id, OSSL_HPKE_AEAD_ID_AES_GCM_256))
        goto end;

    /* real ECH overrides GREASE for that connection only */
    SSL_free(serverssl);
    serverssl = NULL;
    if (!ech_clear_make_store(&es, "example.com")
        || !TEST_true(SSL_CTX_set1_echstore(sctx, es))
        || !TEST_true(SSL_set1_echstore(clientssl, es))
        || !TEST_true(SSL_clear(clientssl))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    SSL_set_verify_result(clientssl, X509_V_OK);
    if (!TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_SUCCESS))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;

    /* removing the store restores the application's GREASE configuration */
    SSL_free(serverssl);
    serverssl = NULL;
    memset(&cap, 0, sizeof(cap));
    cap.wanted_type = 0x0A0A;
    if (!TEST_true(SSL_clear(clientssl))
        || !TEST_true(SSL_set1_echstore(clientssl, NULL))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    SSL_set_msg_callback_arg(clientssl, &cap);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(cap.seen)
        || !TEST_false(cap.parse_error)
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_GREASE))
        goto end;

    res = 1;
end:
    OPENSSL_free(sni);
    OPENSSL_free(outer);
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/* SSL_OP_ECH_GREASE is configuration too: clearing it stops GREASE. */
static int test_ech_ssl_clear_grease_option_off(void)
{
    int res = 0;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    ECH_CH_CAPTURE cap1, cap2;

    if (!ech_clear_make_ctxs(&sctx, &cctx, NULL)
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_options(clientssl, SSL_OP_ECH_GREASE))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;

    memset(&cap1, 0, sizeof(cap1));
    cap1.wanted_type = TLSEXT_TYPE_ech;
    SSL_set_msg_callback(clientssl, ech_ch_capture_msg_cb);
    SSL_set_msg_callback_arg(clientssl, &cap1);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(cap1.seen)
        || !TEST_false(cap1.parse_error))
        goto end;

    SSL_free(serverssl);
    serverssl = NULL;
    memset(&cap2, 0, sizeof(cap2));
    cap2.wanted_type = TLSEXT_TYPE_ech;
    if (!TEST_true(SSL_clear(clientssl)))
        goto end;
    SSL_clear_options(clientssl, SSL_OP_ECH_GREASE);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example")))
        goto end;
    SSL_set_msg_callback_arg(clientssl, &cap2);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_false(cap2.seen)
        || !TEST_false(cap2.parse_error))
        goto end;

    res = 1;
end:
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

static int ech_clear_verify_fail_count = 0;
static int ech_clear_verify_fail_cb(int preverify_ok, X509_STORE_CTX *x509ctx)
{
    ech_clear_verify_fail_count++;
    return 0;
}

/* SSL_set_verify(NULL) retains the previous callback; restore normal checks. */
static int ech_clear_verify_ok_cb(int preverify_ok, X509_STORE_CTX *x509ctx)
{
    return preverify_ok;
}

static int ech_clear_identity_ok(SSL *ssl, const char *sni,
    const char *dns1, const char *dns2)
{
    const char *expected[] = { dns1, dns2 };
    int i;

    if (!TEST_str_eq(SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name), sni))
        return 0;
    for (i = 0; i < 2; i++) {
        const char *host = X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl), i);

        if (expected[i] == NULL) {
            if (!TEST_ptr_null(host))
                return 0;
        } else if (!TEST_ptr(host)
            || !TEST_mem_eq(host, strlen(expected[i]),
                expected[i], strlen(expected[i]))) {
            return 0;
        }
    }
    return TEST_ptr_null(X509_VERIFY_PARAM_get0_host(SSL_get0_param(ssl), 2));
}

/* Build an authenticated client whose ECH configuration will be rejected. */
static int ech_identity_make_rejection(SSL_CTX **sctx, SSL_CTX **cctx,
    OSSL_ECHSTORE **es, SSL **serverssl, SSL **clientssl,
    const char *sni, const char *dns1, const char *dns2)
{
    if (!ech_identity_make_ctxs(sctx, cctx, es, pem_kp1)
        || !TEST_true(create_ssl_objects(*sctx, *cctx, serverssl, clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set1_ech_config_list(*clientssl,
            (const unsigned char *)ec_kp2, ec_kp2len))
        || !TEST_true(SSL_set_tlsext_host_name(*clientssl, sni))
        || !TEST_true(SSL_set1_dnsname(*clientssl, dns1)))
        return 0;
    if (dns2 != NULL && !TEST_true(SSL_add1_dnsname(*clientssl, dns2)))
        return 0;
    SSL_set_verify(*clientssl, SSL_VERIFY_PEER, NULL);
    return 1;
}

/*
 * Retry-config gating across SSL_clear() (RFC 9849 section 6.1.6):
 * retry configs are only handed out when the handshake got far enough
 * that everything except ECH worked (the retry_configs_ok flag).
 * Connection 1 is such an authenticated ECH rejection: the client
 * verifies the certificate for the public name with SSL_VERIFY_PEER, only
 * ECH fails, and the getter returns the retry configs. After SSL_clear(),
 * connection 2 retries with the same wrong config but certificate
 * verification is forced to fail this time, and the getter must then
 * refuse: a stale retry_configs_ok flag would otherwise hand out retry
 * configs received on a connection whose authentication failed.
 */
static int test_ech_ssl_clear_retry_gate(void)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    unsigned char *rc = NULL, *badrc = NULL;
    size_t rclen = 0, badrclen = 0;
    char *sni = NULL, *outer = NULL;

    if (!ech_identity_make_rejection(&sctx, &cctx, &es, &serverssl,
            &clientssl, "back.server.example", "back.server.example",
            "alias.server.example"))
        goto end;

    /*
     * Connection 1: ECH is rejected, but the certificate verifies against
     * the public name front.server.example, so authentication succeeds and the
     * client aborts with ECH_REQUIRED; retry configs are available.
     */
    ERR_clear_error();
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_ECH_REQUIRED)
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_FAILED_ECH)
        || !TEST_true(SSL_ech_get1_retry_config(clientssl, &rc, &rclen))
        || !TEST_ptr(rc)
        || !TEST_size_t_ne(rclen, 0))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;

    /*
     * Connection 2: SSL_clear() must have shut the retry-config gate.
     * The same wrong config is retried (the store survives SSL_clear()),
     * but certificate verification is now forced to fail, so no retry
     * configs may be handed out even though the server sends them again.
     */
    SSL_free(serverssl);
    serverssl = NULL;
    if (!TEST_true(SSL_clear(clientssl))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl,
            "back.server.example")))
        goto end;
    SSL_set_verify(clientssl, SSL_VERIFY_PEER, ech_clear_verify_fail_cb);
    ech_clear_verify_fail_count = 0;
    ERR_clear_error();
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_gt(ech_clear_verify_fail_count, 0)
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_CERTIFICATE_VERIFY_FAILED)
        || !TEST_false(SSL_ech_get1_retry_config(clientssl, &badrc,
            &badrclen))
        || !TEST_ptr_eq(badrc, NULL)
        || !TEST_size_t_eq(badrclen, 0))
        goto end;

    /*
     * Connection 3: the authenticated retry configs succeed on the reused
     * object with no identity setter calls at all - the reset must have
     * restored SNI and preserved the application's DNS names.
     */
    SSL_free(serverssl);
    serverssl = NULL;
    if (!TEST_true(SSL_clear(clientssl))
        || !TEST_true(SSL_set1_ech_config_list(clientssl, rc, rclen))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    SSL_set_verify(clientssl, SSL_VERIFY_PEER, ech_clear_verify_ok_cb);
    if (!TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_int_eq(SSL_get_verify_result(clientssl), X509_V_OK)
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_SUCCESS)
        || !TEST_str_eq(sni, "back.server.example"))
        goto end;

    res = 1;
end:
    OPENSSL_free(rc);
    OPENSSL_free(badrc);
    OPENSSL_free(sni);
    OPENSSL_free(outer);
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/*
 * Preserve independent application identities after rejection. Later setters
 * affect only their own configuration, even when a DNS update equals the
 * public name.
 */
static int test_ech_ssl_clear_identity(int idx)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    X509_VERIFY_PARAM *source = NULL;
    const char *sni = idx == 9 ? NULL : "back.server.example";
    const char *dns1 = idx == 0 ? "one.server.example" : "back.server.example";
    const char *dns2 = idx == 0 ? "two.server.example" : NULL;
    const char *expected_sni = sni;
    char *inner = NULL, *outer = NULL;

    if (!ech_identity_make_rejection(&sctx, &cctx, &es, &serverssl,
            &clientssl, sni, dns1, dns2))
        goto end;
    ERR_clear_error();
    if (!TEST_false(create_ssl_connection(serverssl, clientssl, SSL_ERROR_SSL))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()), SSL_R_ECH_REQUIRED)
        || !ech_clear_identity_ok(clientssl, "front.server.example", dns1, dns2))
        goto end;

    switch (idx) {
    case 1:
    case 10:
        expected_sni = idx == 1 ? "changed.server.example" : NULL;
        if (!TEST_true(SSL_set_tlsext_host_name(clientssl, expected_sni)))
            goto end;
        break;
    case 2:
    case 3:
        expected_sni = idx == 2 ? "echinner.server.example" : NULL;
        if (!TEST_true(SSL_ech_set1_server_names(clientssl,
                expected_sni, NULL, 0)))
            goto end;
        break;
    case 4:
    case 5:
        if (!TEST_true(SSL_ech_set1_outer_server_name(clientssl,
                idx == 4 ? "other.example" : NULL, idx == 5)))
            goto end;
        break;
    case 6:
        dns1 = "changed.server.example";
        if (!TEST_true(SSL_set1_dnsname(clientssl, dns1)))
            goto end;
        break;
    case 7:
        dns2 = "extra.server.example";
        if (!TEST_true(SSL_add1_dnsname(clientssl, dns2)))
            goto end;
        break;
    case 8:
    case 12:
        dns1 = idx == 8 ? "front.server.example" : "direct.server.example";
        if (!TEST_true(X509_VERIFY_PARAM_set1_host(SSL_get0_param(clientssl),
                dns1, 0)))
            goto end;
        break;
    case 11:
        dns1 = "copied.server.example";
        if (!TEST_ptr(source = X509_VERIFY_PARAM_new())
            || !TEST_true(X509_VERIFY_PARAM_set1_host(source, dns1, 0))
            || !TEST_true(SSL_set1_param(clientssl, source)))
            goto end;
        break;
    }
    /* Updating SNI must not discard the failed handshake's status history. */
    if (!TEST_int_eq(SSL_ech_get1_status(clientssl, &inner, &outer),
            SSL_ECH_STATUS_FAILED_ECH)
        || !TEST_str_eq(inner, sni))
        goto end;

    /* Reset neither validates nor reconstructs application DNS names. */
    ech_reject_public_name_calls = 0;
    X509_VERIFY_PARAM_set1_host_input_validation(SSL_get0_param(clientssl),
        ech_reject_public_name);
    if (!TEST_true(SSL_clear(clientssl))
        || !TEST_true(SSL_clear(clientssl))
        || !TEST_int_eq(ech_reject_public_name_calls, 0)
        || !ech_clear_identity_ok(clientssl, expected_sni, dns1, dns2))
        goto end;
    res = 1;
end:
    OPENSSL_free(inner);
    OPENSSL_free(outer);
    X509_VERIFY_PARAM_free(source);
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/*
 * Fallback runs both on a HelloRetryRequest without an ECH extension and on
 * the final ServerHello. The second fallback must not save the public SNI
 * as the application's original SNI.
 */
static int test_ech_ssl_clear_hrr_rejection(void)
{
    int res = 0;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;

    /* plain server without an ECH store; the client attempts real ECH */
    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_load_verify_locations(cctx, rootcert, NULL))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set1_ech_config_list(clientssl,
            (unsigned char *)ec_kp2, ec_kp2len))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl,
            "back.server.example"))
        || !TEST_true(SSL_set1_dnsname(clientssl, "back.server.example"))
        || !TEST_true(SSL_add1_dnsname(clientssl, "alias.server.example"))
        || !TEST_true(SSL_set1_groups_list(serverssl, "P-384"))
        || !TEST_true(SSL_set1_groups_list(clientssl,
            "X25519:P-256:P-384")))
        goto end;
    SSL_set_verify(clientssl, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_client_hello_cb(sctx, ech_clear_hrr_cb, NULL);
    hrr_ch_count = hrr_ech_count = 0;

    /* fallback runs on the HRR and again on the final ServerHello */
    ERR_clear_error();
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_ECH_REQUIRED)
        || !TEST_int_eq(hrr_ch_count, 2) /* HRR: two ClientHellos */
        || !ech_clear_identity_ok(clientssl, "front.server.example",
            "back.server.example", "alias.server.example"))
        goto end;

    /* the second fallback must not have replaced the saved identity */
    if (!TEST_true(SSL_clear(clientssl))
        || !ech_clear_identity_ok(clientssl, "back.server.example",
            "back.server.example", "alias.server.example"))
        goto end;

    res = 1;
end:
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/*
 * Negative check: the preserved origin DNS constraint must be enforced on a
 * later reuse.  back.unique.example is not covered by echserver.pem, so an
 * otherwise authenticated retry must fail certificate verification.
 */
static int test_ech_ssl_clear_identity_retry_mismatch(void)
{
    int res = 0;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    unsigned char *rc = NULL;
    size_t rclen = 0;
    char *sni = NULL, *outer = NULL;

    if (!ech_identity_make_rejection(&sctx, &cctx, &es, &serverssl,
            &clientssl, "back.server.example", "back.unique.example", NULL))
        goto end;

    ERR_clear_error();
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_ECH_REQUIRED)
        || !TEST_int_eq(SSL_ech_get1_status(clientssl, &sni, &outer),
            SSL_ECH_STATUS_FAILED_ECH)
        || !TEST_true(SSL_ech_get1_retry_config(clientssl, &rc, &rclen))
        || !TEST_ptr(rc))
        goto end;
    OPENSSL_free(sni);
    sni = NULL;
    OPENSSL_free(outer);
    outer = NULL;

    /* reset restores SNI and preserves the uncovered origin DNS constraint */
    SSL_free(serverssl);
    serverssl = NULL;
    if (!TEST_true(SSL_clear(clientssl))
        || !ech_clear_identity_ok(clientssl, "back.server.example",
            "back.unique.example", NULL)
        || !TEST_true(SSL_set1_ech_config_list(clientssl, rc, rclen))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL)))
        goto end;
    ERR_clear_error();
    if (!TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_SSL))
        || !TEST_int_eq(ERR_GET_REASON(ERR_peek_last_error()),
            SSL_R_CERTIFICATE_VERIFY_FAILED)
        /* the failure must be the deliberately uncovered origin name */
        || !TEST_int_eq(SSL_get_verify_result(clientssl),
            X509_V_ERR_HOSTNAME_MISMATCH))
        goto end;

    res = 1;
end:
    OPENSSL_free(rc);
    OPENSSL_free(sni);
    OPENSSL_free(outer);
    OSSL_ECHSTORE_free(es);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

/* Derived public names change with the store; explicit outer names survive. */
static int test_ech_ssl_clear_public_name(void)
{
    static const char *expected[] = {
        "front.server.example", "f1.server.example", "explicit.server.example"
    };
    int res = 0, i;
    OSSL_ECHSTORE *es = NULL, *es_c3 = NULL;
    BIO *in = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *sinner = NULL, *souter = NULL;

    if (!ech_identity_make_ctxs(&sctx, &cctx, &es, pem_kp2)
        || !TEST_ptr(es_c3 = OSSL_ECHSTORE_new(libctx, propq)))
        goto end;
    /* The server holds both keys; the second client configuration only kp3. */
    for (i = 0; i < 2; i++) {
        if (!TEST_ptr(in = BIO_new_mem_buf(pem_kp3, (int)strlen(pem_kp3)))
            || !TEST_int_eq(OSSL_ECHSTORE_read_pem(i == 0 ? es : es_c3,
                                in, OSSL_ECH_NO_RETRY),
                1))
            goto end;
        BIO_free(in);
        in = NULL;
    }
    if (!TEST_true(SSL_CTX_set1_echstore(sctx, es)))
        goto end;
    for (i = 0; i < 3; i++) {
        if (i != 0) {
            SSL_free(serverssl);
            serverssl = NULL;
            if (i == 2
                && !TEST_true(SSL_ech_set1_outer_server_name(clientssl,
                    expected[i], 0)))
                goto end;
            if (!TEST_true(SSL_clear(clientssl)))
                goto end;
        }
        if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
                NULL, NULL)))
            goto end;
        if (i == 0) {
            if (!TEST_true(SSL_set1_ech_config_list(clientssl,
                    (const unsigned char *)ec_kp2, ec_kp2len))
                || !TEST_true(SSL_set_tlsext_host_name(clientssl,
                    "back.server.example"))
                || !TEST_true(SSL_set1_dnsname(clientssl, "back.server.example")))
                goto end;
            SSL_set_verify(clientssl, SSL_VERIFY_PEER, NULL);
        } else if (i == 1 && !TEST_true(SSL_set1_echstore(clientssl, es_c3))) {
            goto end;
        }
        ERR_clear_error();
        if (!TEST_true(create_ssl_connection(serverssl, clientssl, SSL_ERROR_NONE))
            || !TEST_int_eq(SSL_ech_get1_status(serverssl, &sinner, &souter),
                SSL_ECH_STATUS_SUCCESS)
            || !TEST_str_eq(souter, expected[i]))
            goto end;
        OPENSSL_free(sinner);
        sinner = NULL;
        OPENSSL_free(souter);
        souter = NULL;
    }
    res = 1;
end:
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OSSL_ECHSTORE_free(es);
    OSSL_ECHSTORE_free(es_c3);
    BIO_free(in);
    SSL_free(clientssl);
    SSL_free(serverssl);
    SSL_CTX_free(cctx);
    SSL_CTX_free(sctx);
    return res;
}

#define TEST_KEYLOG_SIZE 4096
static char c_keylog[TEST_KEYLOG_SIZE];
static char s_keylog[TEST_KEYLOG_SIZE];
static int keylog_overflow = 0;

static void keylog_add(char *buf, const char *line)
{
    if (strlen(buf) + strlen(line) + 2 > TEST_KEYLOG_SIZE) {
        keylog_overflow = 1;
        return;
    }
    OPENSSL_strlcat(buf, line, TEST_KEYLOG_SIZE);
    OPENSSL_strlcat(buf, "\n", TEST_KEYLOG_SIZE);
}

static void c_keylog_cb(const SSL *ssl, const char *line)
{
    keylog_add(c_keylog, line);
}

static void s_keylog_cb(const SSL *ssl, const char *line)
{
    keylog_add(s_keylog, line);
}

static const char *keylog_line(const char *log, const char *label)
{
    const char *p = log;
    size_t label_len = strlen(label);

    while (p != NULL && *p != '\0') {
        if (strncmp(p, label, label_len) == 0 && p[label_len] == ' ')
            return p;
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return NULL;
}

/*
 * A ClientHello carrying an encrypted_client_hello extension of type inner,
 * as a split-mode ECH backend receives it. The server keeps a copy of such a
 * message as the start of the inner transcript.
 */
static const unsigned char inner_ch[] = {
    0x01, 0x00, 0x00, 0x30, /* handshake header */
    0x03, 0x03, /* legacy_version */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* random */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, /* session_id */
    0x00, 0x02, 0x13, 0x01, /* cipher_suites */
    0x01, 0x00, /* compression_methods */
    0x00, 0x05, /* extensions */
    0xfe, 0x0d, 0x00, 0x01, 0x01 /* encrypted_client_hello, inner */
};

#ifndef OPENSSL_NO_TLS1_2
/*
 * A ClientHello sent after a TLSv1.2 handshake is refused with a
 * no_renegotiation warning and the connection carries on. ECH is TLSv1.3 only,
 * so such a ClientHello must not touch the ECH state, nor be retained.
 */
static int ech_reneg_ch_test(void)
{
    int res = 0, i;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_CONNECTION *sc;
    unsigned char buf[16];
    size_t written;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_2_VERSION, TLS1_2_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    /* The default: client initiated renegotiation is refused */
    SSL_CTX_clear_options(sctx, SSL_OP_ALLOW_CLIENT_RENEGOTIATION);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl)))
        goto end;

    for (i = 0; i < 3; i++) {
        if (!TEST_int_gt(ssl3_write_bytes(clientssl, SSL3_RT_HANDSHAKE,
                             inner_ch, sizeof(inner_ch), &written),
                0)
            || !TEST_int_le(SSL_read(serverssl, buf, sizeof(buf)), 0)
            || !TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_WANT_READ))
            goto end;
    }
    if (!TEST_size_t_eq(sc->ext.ech.transbuf_len, 0)
        || !TEST_int_eq(sc->ext.ech.backend, 0))
        goto end;
    res = 1;
end:
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    return res;
}
#endif

#if !defined(OPENSSL_NO_DTLS1_2) && !defined(OPENSSL_NO_DGRAM)
static int dummy_cookie_gen_cb(SSL *ssl, unsigned char *cookie,
    unsigned int *cookie_len)
{
    *cookie = 0;
    *cookie_len = 1;
    return 1;
}

static int dummy_cookie_verify_cb(SSL *ssl, const unsigned char *cookie,
    unsigned int cookie_len)
{
    return cookie_len == 1 && *cookie == 0;
}

/*
 * A cookie-less DTLS ClientHello with legacy_version 0x0303 and an unknown
 * extension (0x0002) whose body starts with an inner ECH extension. Parsed as
 * a TLS ClientHello, without the cookie field, the body is found as an
 * extension of its own.
 */
static const unsigned char dtls_inner_ch[] = {
    0x16, 0xfe, 0xff, 0x00, 0x00, /* record header */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x45,
    0x01, 0x00, 0x00, 0x39, 0x00, 0x00, /* handshake header */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x39,
    0x03, 0x03, /* legacy_version */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, /* random */
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, /* session_id */
    0x00, /* cookie */
    0x00, 0x02, 0xc0, 0x2f, /* cipher_suites */
    0x01, 0x00, /* compression_methods */
    0x00, 0x0d, /* extensions */
    0x00, 0x02, 0x00, 0x09, /* unknown extension */
    0xfe, 0x0d, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00
};

/*
 * A DTLS server doing cookie exchange answers each cookie-less ClientHello
 * with a HelloVerifyRequest. Nothing of such a ClientHello may be retained,
 * and ECH, which we don't support for DTLS, must not be engaged by it.
 */
static int ech_dtls_ch_test(void)
{
    int res = 0;
    SSL_CTX *sctx = NULL;
    SSL *serverssl = NULL;
    SSL_CONNECTION *sc;
    BIO *rbio = NULL, *wbio = NULL;
    unsigned char rec[64];

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(libctx, NULL, DTLS_server_method()))
        || !TEST_true(SSL_CTX_set_max_proto_version(sctx, DTLS1_2_VERSION)))
        goto end;
    SSL_CTX_set_options(sctx, SSL_OP_COOKIE_EXCHANGE);
    SSL_CTX_set_cookie_generate_cb(sctx, dummy_cookie_gen_cb);
    SSL_CTX_set_cookie_verify_cb(sctx, dummy_cookie_verify_cb);
    if (!TEST_ptr(serverssl = SSL_new(sctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(rbio = BIO_new(BIO_s_dgram_mem()))
        || !TEST_ptr(wbio = BIO_new(BIO_s_dgram_mem())))
        goto end;
    SSL_set_bio(serverssl, rbio, wbio);
    if (!TEST_int_eq(BIO_write(rbio, dtls_inner_ch, sizeof(dtls_inner_ch)),
            (int)sizeof(dtls_inner_ch))
        || !TEST_int_le(SSL_accept(serverssl), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, 0), SSL_ERROR_WANT_READ)
        /* the answer is a HelloVerifyRequest */
        || !TEST_int_ge(BIO_read(wbio, rec, sizeof(rec)), 14)
        || !TEST_int_eq(rec[0], SSL3_RT_HANDSHAKE)
        || !TEST_int_eq(rec[13], DTLS1_MT_HELLO_VERIFY_REQUEST)
        || !TEST_size_t_eq(sc->ext.ech.transbuf_len, 0)
        || !TEST_int_eq(sc->ext.ech.backend, 0))
        goto end;
    res = 1;
end:
    SSL_free(serverssl);
    SSL_CTX_free(sctx);
    return res;
}
#endif

/*
 * SSL_stateless() can be called on the same SSL object again and again, and
 * each ClientHello it rejects starts afresh. The inner transcript must hold
 * just the latest ClientHello rather than every one received.
 */
static int ech_stateless_ch_test(void)
{
    int res = 0, i;
    SSL_CTX *sctx = NULL;
    SSL *serverssl = NULL;
    SSL_CONNECTION *sc;
    BIO *rbio = NULL, *wbio = NULL;
    const unsigned char rechdr[] = {
        SSL3_RT_HANDSHAKE, 0x03, 0x03, 0x00, sizeof(inner_ch)
    };

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(libctx, NULL, TLS_server_method()))
        || !TEST_true(SSL_CTX_use_certificate_file(sctx, cert,
            SSL_FILETYPE_PEM))
        || !TEST_true(SSL_CTX_use_PrivateKey_file(sctx, privkey,
            SSL_FILETYPE_PEM))
        || !TEST_ptr(serverssl = SSL_new(sctx))
        || !TEST_ptr(sc = SSL_CONNECTION_FROM_SSL_ONLY(serverssl))
        || !TEST_ptr(rbio = BIO_new(BIO_s_mem()))
        || !TEST_ptr(wbio = BIO_new(BIO_s_mem())))
        goto end;
    BIO_set_mem_eof_return(rbio, -1);
    SSL_set_bio(serverssl, rbio, wbio);

    for (i = 0; i < 3; i++) {
        if (!TEST_int_eq(BIO_write(rbio, rechdr, sizeof(rechdr)),
                (int)sizeof(rechdr))
            || !TEST_int_eq(BIO_write(rbio, inner_ch, sizeof(inner_ch)),
                (int)sizeof(inner_ch))
            || !TEST_int_eq(SSL_stateless(serverssl), -1)
            || !TEST_size_t_eq(sc->ext.ech.transbuf_len, sizeof(inner_ch)))
            goto end;
    }
    res = 1;
end:
    SSL_free(serverssl);
    SSL_CTX_free(sctx);
    return res;
}

/* compare two keylog lines (each terminated by newline or NUL) */
static int keylog_line_eq(const char *a, const char *b)
{
    size_t la = strcspn(a, "\n"), lb = strcspn(b, "\n");

    return la == lb && memcmp(a, b, la) == 0;
}

/* compare the client random fields of two keylog lines */
static int keylog_line_rnd_same(const char *a, const char *b)
{
    a = strchr(a, ' ');
    b = strchr(b, ' ');
    if (a == NULL || b == NULL)
        return 0;
    return strncmp(a + 1, b + 1, 2 * SSL3_RANDOM_SIZE) == 0;
}

/* check the client random field of a keylog line is the hex of rnd */
static int keylog_line_rnd_eq(const char *line, const unsigned char *rnd)
{
    const char *hexdig = "0123456789abcdef";
    const char *p = strchr(line, ' ');
    size_t i;

    if (p == NULL)
        return 0;
    p++;
    for (i = 0; i < SSL3_RANDOM_SIZE; i++) {
        if (p[2 * i] != hexdig[rnd[i] >> 4]
            || p[2 * i + 1] != hexdig[rnd[i] & 0x0f])
            return 0;
    }
    return p[2 * SSL3_RANDOM_SIZE] == ' ';
}

/*
 * When ECH is negotiated, keylog callback output is tagged with the inner
 * ClientHello random, so that client and server log identical lines for the
 * same secret. The 1st iteration is a plain handshake, the 2nd adds a HRR and
 * the 3rd resumes with early data, whose secrets are logged before the client
 * knows if the server accepted the ECH. The 4th also resumes with early data,
 * but the server rejects the ECH: the early secrets were derived from the
 * inner CH so keep the inner random, while the handshake secrets belong to
 * the outer handshake and must be tagged with the outer random.
 */
static int test_ech_keylog_random(int idx)
{
    int res = 0, clientstatus, serverstatus;
    OSSL_ECHSTORE *es = NULL, *es2 = NULL;
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    SSL_CTX *c = NULL, *s = NULL;
    SSL *cssl = NULL, *sssl = NULL;
    SSL_SESSION *sess = NULL;
    char *cinner = NULL, *couter = NULL, *sinner = NULL, *souter = NULL;
    unsigned char inner_rnd[SSL3_RANDOM_SIZE], outer_rnd[SSL3_RANDOM_SIZE];
    unsigned char srv_rnd[SSL3_RANDOM_SIZE];
    unsigned char ed[21], buf[1024];
    size_t written = 0, readbytes = 0, l, lstart;
    static const size_t both_sides[] = { 3, 5, 6 };
    static const char *labels[] = {
        /* the early data labels only apply for the 3rd iteration */
        "CLIENT_EARLY_TRAFFIC_SECRET",
        "EARLY_EXPORTER_SECRET",
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET"
    };

    c_keylog[0] = s_keylog[0] = '\0';
    keylog_overflow = 0;
    memset(ed, 'A', sizeof(ed));
    if (!TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION,
            0, "example.com", hpke_suite))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &s, &c, cert, privkey)))
        goto end;
    if (idx >= 2
        && (!TEST_true(SSL_CTX_set_options(s, SSL_OP_NO_ANTI_REPLAY))
            || !TEST_true(SSL_CTX_set_max_early_data(s,
                SSL3_RT_MAX_PLAIN_LENGTH))
            || !TEST_true(SSL_CTX_set_recv_max_early_data(s,
                SSL3_RT_MAX_PLAIN_LENGTH))))
        goto end;
    SSL_CTX_set_keylog_callback(c, c_keylog_cb);
    SSL_CTX_set_keylog_callback(s, s_keylog_cb);
    if (!TEST_true(SSL_CTX_set1_echstore(s, es))
        || !TEST_true(SSL_CTX_set1_echstore(c, es))
        || !TEST_true(create_ssl_objects(s, c, &sssl,
            &cssl, NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(cssl, "server.example")))
        goto end;
    /* force a HRR for the 2nd iteration */
    if (idx == 1 && !TEST_true(SSL_set1_groups_list(sssl, "P-384")))
        goto end;
    if (!TEST_true(create_ssl_connection(sssl, cssl,
            SSL_ERROR_NONE)))
        goto end;
    if (idx >= 2) {
        /* resume with early data, checking only the 2nd connection */
        sess = SSL_get1_session(cssl);
        SSL_shutdown(cssl);
        SSL_shutdown(sssl);
        SSL_free(sssl);
        SSL_free(cssl);
        sssl = cssl = NULL;
        c_keylog[0] = s_keylog[0] = '\0';
        if (!TEST_ptr(sess)
            || !TEST_true(create_ssl_objects(s, c, &sssl,
                &cssl, NULL, NULL))
            || !TEST_true(SSL_set_tlsext_host_name(cssl, "server.example"))
            || !TEST_true(SSL_set_session(cssl, sess)))
            goto end;
        /*
         * for the 4th iteration give the client an ECHConfig whose key
         * the server does not have, so that the server rejects the ECH
         */
        if (idx == 3
            && (!TEST_ptr(es2 = OSSL_ECHSTORE_new(libctx, propq))
                || !TEST_true(OSSL_ECHSTORE_new_config(es2,
                    OSSL_ECH_CURRENT_VERSION, 0, "example.com",
                    hpke_suite))
                || !TEST_true(SSL_set1_echstore(cssl, es2))))
            goto end;
        if (!TEST_true(SSL_write_early_data(cssl, ed, sizeof(ed),
                &written))
            || !TEST_size_t_eq(written, sizeof(ed)))
            goto end;
        if (idx == 3) {
            /* the server can neither decrypt the ECH nor resume */
            if (!TEST_int_eq(SSL_read_early_data(sssl, buf, sizeof(buf),
                                 &readbytes),
                    SSL_READ_EARLY_DATA_FINISH)
                || !TEST_int_eq(SSL_get_early_data_status(sssl),
                    SSL_EARLY_DATA_REJECTED)
                /* the client aborts on finding its ECH was rejected */
                || !TEST_false(create_ssl_connection(sssl, cssl,
                    SSL_R_ECH_REQUIRED)))
                goto end;
        } else {
            if (!TEST_int_eq(SSL_read_early_data(sssl, buf, sizeof(buf),
                                 &readbytes),
                    SSL_READ_EARLY_DATA_SUCCESS)
                || !TEST_size_t_eq(written, readbytes)
                || !TEST_true(SSL_write_early_data(sssl, ed, sizeof(ed),
                    &written))
                || !TEST_true(SSL_read_ex(cssl, buf, sizeof(buf),
                    &readbytes)))
                goto end;
            /* drive the server through the client Finished */
            if (!TEST_true(SSL_write_ex(cssl, ed, sizeof(ed), &written))
                || !TEST_true(SSL_read_ex(sssl, buf, sizeof(buf),
                    &readbytes)))
                goto end;
        }
    }
    /* override cert verification */
    SSL_set_verify_result(cssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(cssl, &cinner, &couter);
    serverstatus = SSL_ech_get1_status(sssl, &sinner, &souter);
    if (idx == 3) {
        /* the server can't distinguish an ECH it can't decrypt from GREASE */
        if (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_FAILED)
            || !TEST_int_eq(serverstatus, SSL_ECH_STATUS_GREASE)
            || !TEST_false(keylog_overflow))
            goto end;
        /*
         * the server never decrypted the inner CH, so both sides see
         * the outer CH random as the client random
         */
        if (!TEST_size_t_eq(SSL_get_client_random(cssl, outer_rnd,
                                sizeof(outer_rnd)),
                sizeof(outer_rnd))
            || !TEST_size_t_eq(SSL_get_client_random(sssl, srv_rnd,
                                   sizeof(srv_rnd)),
                sizeof(srv_rnd))
            || !TEST_int_eq(memcmp(outer_rnd, srv_rnd, SSL3_RANDOM_SIZE), 0))
            goto end;
        /*
         * the client's early secrets were derived from the inner CH and
         * keep its random, which the server (who logs no early lines)
         * never learned
         */
        for (l = 0; l < 2; l++) {
            const char *cline;

            if (!TEST_ptr(cline = keylog_line(c_keylog, labels[l]))
                || !TEST_ptr_null(keylog_line(s_keylog, labels[l]))
                || !TEST_false(keylog_line_rnd_eq(cline, outer_rnd))) {
                TEST_info("keylog mismatch for label %s", labels[l]);
                goto end;
            }
        }
        /* both early secrets must be tagged with the same (inner) random */
        if (!TEST_true(keylog_line_rnd_same(keylog_line(c_keylog, labels[0]),
                keylog_line(c_keylog, labels[1]))))
            goto end;

        /*
         * the later secrets belong to the outer handshake and must be
         * tagged with the outer random - the client aborts before ever
         * using (and so logging) its own handshake or traffic keys, so
         * only the server-side secrets and the exporter appear in both
         * logs
         */
        for (l = 0; l < OSSL_NELEM(both_sides); l++) {
            const char *cline, *sline;
            const char *label = labels[both_sides[l]];

            if (!TEST_ptr(cline = keylog_line(c_keylog, label))
                || !TEST_ptr(sline = keylog_line(s_keylog, label))
                || !TEST_true(keylog_line_eq(cline, sline))
                || !TEST_true(keylog_line_rnd_eq(cline, outer_rnd))) {
                TEST_info("keylog mismatch for label %s", label);
                goto end;
            }
        }
        res = 1;
        goto end;
    }
    if (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS)
        || !TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS)
        || !TEST_false(keylog_overflow))
        goto end;
    /*
     * With ECH the client's s3.client_random is the outer CH random
     * while the server, having decrypted the ECH, has the inner - so
     * the server's value tells us the random the logs must be using
     */
    if (!TEST_size_t_eq(SSL_get_client_random(cssl, outer_rnd,
                            sizeof(outer_rnd)),
            sizeof(outer_rnd))
        || !TEST_size_t_eq(SSL_get_client_random(sssl, inner_rnd,
                               sizeof(inner_rnd)),
            sizeof(inner_rnd))
        || !TEST_int_ne(memcmp(outer_rnd, inner_rnd, SSL3_RANDOM_SIZE), 0))
        goto end;
    /*
     * client and server must log identical lines, tagged with the
     * inner CH random - before the fix in ssl_log_secret the client
     * tagged these with the outer CH random while the server used
     * the inner
     */
    lstart = (idx == 2 ? 0 : 2);
    for (l = lstart; l < OSSL_NELEM(labels); l++) {
        const char *cline, *sline;

        if (!TEST_ptr(cline = keylog_line(c_keylog, labels[l]))
            || !TEST_ptr(sline = keylog_line(s_keylog, labels[l]))
            || !TEST_true(keylog_line_eq(cline, sline))
            || !TEST_true(keylog_line_rnd_eq(cline, inner_rnd))) {
            TEST_info("keylog mismatch for label %s", labels[l]);
            goto end;
        }
    }
    res = 1;
end:
    OSSL_ECHSTORE_free(es);
    OSSL_ECHSTORE_free(es2);
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    SSL_SESSION_free(sess);
    SSL_free(cssl);
    SSL_free(sssl);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return res;
}

static int ech_admit_cb(int preverify_ok, X509_STORE_CTX *ctx)
{
    return 1;
}

/*
 * Regression: on the server, SSL_ech_get1_status() must not derive its
 * SUCCESS/BAD_NAME result from verify_result.  On the server verify_result is
 * the client certificate's verdict, which is unrelated to ECH.  Here the server
 * requests a client certificate, trusts no CA, and admits the failing chain
 * through its verify callback (as a fingerprint- or ACL-based deployment does),
 * so a successful handshake is left with a non-OK verify_result.  ECH still
 * succeeded, so the server status must be SSL_ECH_STATUS_SUCCESS, not
 * SSL_ECH_STATUS_BAD_NAME.
 */
static int ech_unauth_client_status_test(void)
{
    int res = 0, serverstatus;
    OSSL_ECHSTORE *es = NULL;
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *sinner = NULL, *souter = NULL;

    if (!TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0,
            "example.com", hpke_suite))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    /*
     * The server requests a client certificate but trusts no CA, admitting
     * whatever the client sends via the callback -- so a successful handshake
     * leaves verify_result non-OK.
     */
    SSL_CTX_set_verify(sctx, SSL_VERIFY_PEER, ech_admit_cb);
    if (!TEST_true(SSL_CTX_use_certificate_file(cctx, cert, SSL_FILETYPE_PEM))
        || !TEST_true(SSL_CTX_use_PrivateKey_file(cctx, privkey,
            SSL_FILETYPE_PEM))
        || !TEST_true(SSL_CTX_set1_echstore(cctx, es))
        || !TEST_true(SSL_CTX_set1_echstore(sctx, es))
        || !TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE)))
        goto end;
    /* The scenario is only meaningful if the client was admitted non-OK. */
    if (!TEST_int_ne((int)SSL_get_verify_result(serverssl), X509_V_OK))
        goto end;
    serverstatus = SSL_ech_get1_status(serverssl, &sinner, &souter);
    if (verbose)
        TEST_info("server status %d (verify_result %ld)", serverstatus,
            SSL_get_verify_result(serverssl));
    if (!TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    res = 1;
end:
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_ECHSTORE_free(es);
    return res;
}

/*
 * A server which rejects the client's ECH and also sends a HRR. In the 1st
 * iteration the server has a different ECH key, so treats the ECH as GREASE,
 * includes an ECH extension with a random value in the HRR and sends
 * retry-configs. In the 2nd the server has no ECH, so its HRR has no ECH
 * extension. Either way the client should fall back to the public_name
 * once, keeping the inner SNI it tried, and fail with ech_required after
 * the handshake.
 */
static int ech_hrr_reject_test(int idx)
{
    int res = 0, clientstatus;
    OSSL_ECHSTORE *es = NULL;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    char *cinner = NULL, *couter = NULL;
    unsigned char *retryconfig = NULL;
    size_t retryconfiglen = 0;
    BIO *in = NULL;

    if (!TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey)))
        goto end;
    if (idx == 0
        && (!TEST_ptr(in = BIO_new(BIO_s_mem()))
            || !TEST_int_gt(BIO_write(in, pem_kp2, (int)strlen(pem_kp2)), 0)
            || !TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
            || !TEST_true(OSSL_ECHSTORE_read_pem(es, in, OSSL_ECH_FOR_RETRY))
            || !TEST_true(SSL_CTX_set1_echstore(sctx, es))))
        goto end;
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set1_ech_config_list(clientssl,
            (unsigned char *)ec_kp1, ec_kp1len))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        /* force a HRR */
        || !TEST_true(SSL_set1_groups_list(serverssl, "P-384"))
        || !TEST_false(create_ssl_connection(serverssl, clientssl,
            SSL_R_ECH_REQUIRED)))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (verbose)
        TEST_info("client status %d, %s, %s", clientstatus, cinner, couter);
    if (!TEST_int_eq(clientstatus, idx == 0 ? SSL_ECH_STATUS_FAILED_ECH : SSL_ECH_STATUS_FAILED)
        || !TEST_str_eq(cinner, "server.example")
        || !TEST_str_eq(couter, "example.com"))
        goto end;
    if (idx == 0
        && (!TEST_true(SSL_ech_get1_retry_config(clientssl, &retryconfig,
                &retryconfiglen))
            || !TEST_ptr(retryconfig)))
        goto end;
    res = 1;
end:
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    OPENSSL_free(retryconfig);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_ECHSTORE_free(es);
    BIO_free(in);
    return res;
}

static unsigned char sni_cb_random[SSL3_RANDOM_SIZE];
static int sni_cb_random_cnt = 0;

static int sni_cb_server_random(SSL *s, int *al, void *arg)
{
    sni_cb_random_cnt++;
    if (SSL_get_server_random(s, sni_cb_random, sizeof(sni_cb_random))
        != SSL3_RANDOM_SIZE) {
        *al = SSL_AD_INTERNAL_ERROR;
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    return SSL_TLSEXT_ERR_OK;
}

/*
 * The server random is available to the callbacks invoked while the
 * ClientHello is processed, but when ECH is accepted its final 8 bytes are
 * replaced with the acceptance confirmation only while the ServerHello is
 * constructed. So a value observed from such a callback must match the one
 * finally sent in all but those bytes.
 * idx 0: ECH accepted, idx 1: ECH accepted after a HRR, idx 2: no ECH
 */
static int test_ech_cb_server_random(int idx)
{
    int res = 0, clientstatus, serverstatus;
    OSSL_ECHSTORE *es = NULL;
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    SSL_CTX *c = NULL, *s = NULL;
    SSL *cssl = NULL, *sssl = NULL;
    char *cinner = NULL, *couter = NULL, *sinner = NULL, *souter = NULL;
    unsigned char srv_rnd[SSL3_RANDOM_SIZE], clnt_rnd[SSL3_RANDOM_SIZE];
    const size_t siglen = 8; /* length of the ECH acceptance confirmation */
    const size_t prefix = SSL3_RANDOM_SIZE - siglen;

    if (!TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION,
            0, "example.com", hpke_suite))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(),
            TLS1_3_VERSION, TLS1_3_VERSION,
            &s, &c, cert, privkey))
        || !TEST_true(SSL_CTX_set_tlsext_servername_callback(s,
            sni_cb_server_random)))
        goto end;
    if (idx != 2
        && (!TEST_true(SSL_CTX_set1_echstore(s, es))
            || !TEST_true(SSL_CTX_set1_echstore(c, es))))
        goto end;
    if (!TEST_true(create_ssl_objects(s, c, &sssl, &cssl, NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(cssl, "server.example")))
        goto end;
    /* force a HRR for the 2nd iteration */
    if (idx == 1 && !TEST_true(SSL_set1_groups_list(sssl, "P-384")))
        goto end;
    sni_cb_random_cnt = 0;
    if (!TEST_true(create_ssl_connection(sssl, cssl, SSL_ERROR_NONE)))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(cssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(cssl, &cinner, &couter);
    serverstatus = SSL_ech_get1_status(sssl, &sinner, &souter);
    if (idx != 2
        && (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS)
            || !TEST_int_eq(serverstatus, SSL_ECH_STATUS_SUCCESS)))
        goto end;
    if (idx == 2
        && (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_NOT_CONFIGURED)
            || !TEST_int_eq(serverstatus, SSL_ECH_STATUS_NOT_CONFIGURED)))
        goto end;
    /* with a HRR the callback runs once per ClientHello */
    if (!TEST_int_eq(sni_cb_random_cnt, idx == 1 ? 2 : 1)
        || !TEST_size_t_eq(SSL_get_server_random(sssl, srv_rnd, sizeof(srv_rnd)),
            SSL3_RANDOM_SIZE)
        || !TEST_size_t_eq(SSL_get_server_random(cssl, clnt_rnd, sizeof(clnt_rnd)),
            SSL3_RANDOM_SIZE)
        || !TEST_mem_eq(srv_rnd, sizeof(srv_rnd), clnt_rnd, sizeof(clnt_rnd))
        || !TEST_mem_eq(sni_cb_random, prefix, srv_rnd, prefix))
        goto end;
    if (idx != 2) {
        /* the ECH acceptance confirmation replaced the final bytes */
        if (!TEST_mem_ne(sni_cb_random + prefix, siglen,
                srv_rnd + prefix, siglen))
            goto end;
    } else {
        if (!TEST_mem_eq(sni_cb_random, SSL3_RANDOM_SIZE,
                srv_rnd, sizeof(srv_rnd)))
            goto end;
    }
    res = 1;
end:
    OPENSSL_free(sinner);
    OPENSSL_free(souter);
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    OSSL_ECHSTORE_free(es);
    SSL_free(cssl);
    SSL_free(sssl);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return res;
}

/*
 * Resuming a session from the client session cache with ECH must not
 * change the session ID the session is cached under, so that the cache
 * can still find it and flushing the cache removes it.
 */
static int ech_resume_client_cache_test(void)
{
    int res = 0, clientstatus;
    OSSL_ECHSTORE *es = NULL;
    OSSL_HPKE_SUITE hpke_suite = OSSL_HPKE_SUITE_DEFAULT;
    SSL_CTX *cctx = NULL, *sctx = NULL;
    SSL *clientssl = NULL, *serverssl = NULL;
    SSL_SESSION *sess = NULL;
    char *cinner = NULL, *couter = NULL;
    const unsigned char *id;
    unsigned char oldid[SSL_MAX_SSL_SESSION_ID_LENGTH];
    unsigned int idlen = 0, oldidlen = 0;

    if (!TEST_ptr(es = OSSL_ECHSTORE_new(libctx, propq))
        || !TEST_true(OSSL_ECHSTORE_new_config(es, OSSL_ECH_CURRENT_VERSION, 0,
            "example.com", hpke_suite))
        || !TEST_true(create_ssl_ctx_pair(libctx, TLS_server_method(),
            TLS_client_method(), TLS1_3_VERSION, TLS1_3_VERSION,
            &sctx, &cctx, cert, privkey))
        || !TEST_true(SSL_CTX_set1_echstore(cctx, es))
        || !TEST_true(SSL_CTX_set1_echstore(sctx, es)))
        goto end;
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_CLIENT);
    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_ptr(sess = SSL_get1_session(clientssl)))
        goto end;
    id = SSL_SESSION_get_id(sess, &oldidlen);
    if (!TEST_uint_gt(oldidlen, 0)
        || !TEST_uint_le(oldidlen, sizeof(oldid)))
        goto end;
    memcpy(oldid, id, oldidlen);
    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);
    SSL_free(serverssl);
    SSL_free(clientssl);
    serverssl = clientssl = NULL;

    if (!TEST_true(create_ssl_objects(sctx, cctx, &serverssl, &clientssl,
            NULL, NULL))
        || !TEST_true(SSL_set_tlsext_host_name(clientssl, "server.example"))
        || !TEST_true(SSL_set_session(clientssl, sess))
        || !TEST_true(create_ssl_connection(serverssl, clientssl,
            SSL_ERROR_NONE))
        || !TEST_true(SSL_session_reused(clientssl)))
        goto end;
    /* override cert verification */
    SSL_set_verify_result(clientssl, X509_V_OK);
    clientstatus = SSL_ech_get1_status(clientssl, &cinner, &couter);
    if (!TEST_int_eq(clientstatus, SSL_ECH_STATUS_SUCCESS))
        goto end;
    id = SSL_SESSION_get_id(sess, &idlen);
    if (!TEST_mem_eq(id, idlen, oldid, oldidlen))
        goto end;
    SSL_CTX_flush_sessions_ex(cctx, 0);
    if (!TEST_long_eq(SSL_CTX_sess_number(cctx), 0))
        goto end;
    res = 1;
end:
    OPENSSL_free(cinner);
    OPENSSL_free(couter);
    SSL_SESSION_free(sess);
    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    OSSL_ECHSTORE_free(es);
    return res;
}

/*
 * A TLSv1.2 ClientHello (no supported_versions) that carries an inner
 * "encrypted_client_hello" extension, as an on-path attacker could
 * produce by rewriting a TLSv1.3 client's ClientHello.
 */
#ifndef OPENSSL_NO_TLS1_2
static const unsigned char v12_ch_with_inner_ech[] = {
    /* record header */
    0x16, 0x03, 0x01, 0x00, 0x4e,
    /* ClientHello, length 74 */
    0x01, 0x00, 0x00, 0x4a,
    0x03, 0x03,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    /* empty session id */
    0x00,
    /* TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 */
    0x00, 0x02, 0xc0, 0x2f,
    /* null compression */
    0x01, 0x00,
    /* extensions, length 31 */
    0x00, 0x1f,
    /* supported_groups: secp256r1, x25519 */
    0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x1d,
    /* ec_point_formats: uncompressed */
    0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,
    /* signature_algorithms: rsa_pss_rsae_sha256, rsa_pkcs1_sha256 */
    0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x08, 0x04, 0x04, 0x01,
    /* encrypted_client_hello, type inner */
    0xfe, 0x0d, 0x00, 0x01, 0x01
};

/*
 * A server that supports TLSv1.3 but negotiates TLSv1.2 must put the
 * RFC 8446 downgrade sentinel in its ServerHello.random, even when the
 * ClientHello has an inner ECH extension: ECH acceptance is only
 * signalled with TLSv1.3 and must not overwrite the sentinel.
 */
static int ech_v12_downgrade_sentinel_test(void)
{
    static const unsigned char dgrd[8] = {
        0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01
    };
    int res = 0;
    SSL_CTX *sctx = NULL;
    SSL *serverssl = NULL;
    BIO *rbio = NULL, *wbio = NULL;
    unsigned char srandom[SSL3_RANDOM_SIZE];

    if (!TEST_ptr(sctx = SSL_CTX_new_ex(libctx, propq, TLS_server_method()))
        || !TEST_true(SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION))
        || !TEST_true(SSL_CTX_use_certificate_file(sctx, cert,
            SSL_FILETYPE_PEM))
        || !TEST_true(SSL_CTX_use_PrivateKey_file(sctx, privkey,
            SSL_FILETYPE_PEM))
        || !TEST_ptr(serverssl = SSL_new(sctx))
        || !TEST_ptr(rbio = BIO_new(BIO_s_mem()))
        || !TEST_ptr(wbio = BIO_new(BIO_s_mem())))
        goto end;
    SSL_set_bio(serverssl, rbio, wbio);
    rbio = wbio = NULL;
    if (!TEST_int_eq(BIO_write(SSL_get_rbio(serverssl), v12_ch_with_inner_ech,
                         sizeof(v12_ch_with_inner_ech)),
            (int)sizeof(v12_ch_with_inner_ech))
        /* The server writes its first flight then waits for the client */
        || !TEST_int_le(SSL_accept(serverssl), 0)
        || !TEST_int_eq(SSL_get_error(serverssl, -1), SSL_ERROR_WANT_READ)
        || !TEST_int_eq(SSL_version(serverssl), TLS1_2_VERSION)
        || !TEST_size_t_eq(SSL_get_server_random(serverssl, srandom,
                               sizeof(srandom)),
            sizeof(srandom))
        || !TEST_mem_eq(srandom + sizeof(srandom) - sizeof(dgrd), sizeof(dgrd),
            dgrd, sizeof(dgrd)))
        goto end;
    res = 1;
end:
    BIO_free(rbio);
    BIO_free(wbio);
    SSL_free(serverssl);
    SSL_CTX_free(sctx);
    return res;
}

#endif /* OPENSSL_NO_TLS1_2 */

#endif

int setup_tests(void)
{
#ifndef OPENSSL_NO_ECH
    OPTION_CHOICE o;
    int suite_combos;

    while ((o = opt_next()) != OPT_EOF) {
        switch (o) {
        case OPT_VERBOSE:
            verbose = 1;
            break;
        case OPT_TEST_CASES:
            break;
        default:
            return 0;
        }
    }
    certsdir = test_get_argument(0);
    if (certsdir == NULL)
        certsdir = DEF_CERTS_DIR;
    cert = test_mk_file_path(certsdir, "echserver.pem");
    if (cert == NULL)
        goto err;
    privkey = test_mk_file_path(certsdir, "echserver.key");
    if (privkey == NULL)
        goto err;
    rootcert = test_mk_file_path(certsdir, "rootcert.pem");
    if (rootcert == NULL)
        goto err;
    ADD_ALL_TESTS(ech_ingest_test, OSSL_NELEM(ingest_tvs));
    ADD_TEST(ech_store_null_calls);
    ADD_ALL_TESTS(ech_test_file_read, OSSL_NELEM(fnames));
    ADD_TEST(ech_api_basic_calls);
    ADD_TEST(ech_boring_compat);
    ADD_TEST(ech_bad_public_names);
    suite_combos = OSSL_NELEM(kem_str_list) * OSSL_NELEM(kdf_str_list)
        * OSSL_NELEM(aead_str_list);
    ADD_ALL_TESTS(test_ech_suites, suite_combos);
    ADD_ALL_TESTS(test_ech_hrr, suite_combos);
    ADD_ALL_TESTS(test_ech_early, suite_combos);
    ADD_ALL_TESTS(ech_custom_test, suite_combos);
    ADD_ALL_TESTS(ech_custom_hrr_test, suite_combos);
    ADD_ALL_TESTS(ech_enoe_test, suite_combos);
    ADD_ALL_TESTS(ech_cb_test, suite_combos);
    ADD_ALL_TESTS(ech_v12_test, suite_combos);
    ADD_ALL_TESTS(test_ech_verify_dnsname, 14);
    ADD_ALL_TESTS(test_ech_ssl_clear_client_reuse, 2);
    ADD_ALL_TESTS(test_ech_ssl_clear_alpn, 6);
    ADD_ALL_TESTS(test_ech_ssl_clear_server_reuse, 3);
    ADD_ALL_TESTS(test_ech_ssl_clear_fresh_config, 3);
    ADD_TEST(test_ech_ssl_clear_grease_persist);
    ADD_TEST(test_ech_ssl_clear_grease_option_off);
    ADD_TEST(test_ech_ssl_clear_retry_gate);
    ADD_ALL_TESTS(test_ech_ssl_clear_identity, 13);
    ADD_TEST(test_ech_ssl_clear_hrr_rejection);
    ADD_TEST(test_ech_ssl_clear_identity_retry_mismatch);
    ADD_TEST(test_ech_ssl_clear_public_name);
    ADD_ALL_TESTS(ech_in_out_test, 14);
    ADD_ALL_TESTS(ech_alpn_in_out_test, 3);
    ADD_ALL_TESTS(ech_grease_test, 4);
#ifndef OPENSSL_NO_TLS1_2
    ADD_TEST(ech_reneg_ch_test);
#endif
#if !defined(OPENSSL_NO_DTLS1_2) && !defined(OPENSSL_NO_DGRAM)
    ADD_TEST(ech_dtls_ch_test);
#endif
    ADD_TEST(ech_stateless_ch_test);
    ADD_ALL_TESTS(test_ech_no_inner, suite_combos);
    ADD_ALL_TESTS(test_ech_keylog_random, 4);
    ADD_TEST(ech_unauth_client_status_test);
    ADD_ALL_TESTS(ech_hrr_reject_test, 2);
    ADD_ALL_TESTS(test_ech_cb_server_random, 3);
    ADD_TEST(ech_resume_client_cache_test);
#ifndef OPENSSL_NO_TLS1_2
    ADD_TEST(ech_v12_downgrade_sentinel_test);
#endif
    return 1;
err:
    return 0;
#endif
    return 1;
}

void cleanup_tests(void)
{
#ifndef OPENSSL_NO_ECH
    OPENSSL_free(cert);
    OPENSSL_free(privkey);
    OPENSSL_free(rootcert);
#endif
}
