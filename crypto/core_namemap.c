/*
 * Copyright 2019-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include "internal/namemap.h"
#include "internal/tsan_assist.h"
#include "internal/hashtable.h"
#include "internal/rcu/hashtable.h"
#include "internal/sizes.h"
#include "crypto/context.h"
#include "crypto/evp.h"

/* Names are told apart by their first NAMEMAP_NAME_LEN characters. */
#define NAMEMAP_NAME_LEN 64

/* 1 << NAMEMAP_HT_BITS buckets; chains grow beyond that many names. */
#define NAMEMAP_HT_BITS 10

/*
 * A name, held once: it is an element of the name->number table and its
 * |name| is the string stored in the number->names stack, which owns it.
 * Nothing changes after the entry has been added, and entries are only
 * freed with the namemap, so the table is read without a lock.
 */
typedef struct namemap_entry_st {
    OSSL_QUEUE_MEMBER(namenum);
    uint64_t hash; /* of the folded key */
    size_t keylen; /* strlen(name), at most NAMEMAP_NAME_LEN */
    int number;
    char name[1]; /* as registered, NUL terminated */
} NAMEMAP_ENTRY;

DEFINE_QUEUE_OF(namenum, NAMEMAP_ENTRY);
DEFINE_HTABLE_OF(namenum, NAMEMAP_ENTRY, NAMEMAP_HT_BITS);
DEFINE_HTABLE_RCU_OF(namenum, NAMEMAP_ENTRY);

/*
 * Names compare case insensitively, by clearing the bit that tells an upper
 * from a lower case letter. Two names are the same when their keys, the
 * first NAMEMAP_NAME_LEN characters folded this way, are.
 */
#if defined(CHARSET_EBCDIC) && !defined(CHARSET_EBCDIC_TEST)
#define NAMEMAP_FOLD 0xbfU
#else
#define NAMEMAP_FOLD 0xdfU
#endif

/*
 * Keys are hashed and compared a word at a time. The words are read in the
 * host's byte order, which is as good as any: neither a word nor a hash
 * leaves the process.
 */
static ossl_inline uint64_t namemap_fold64(const char *p)
{
    uint64_t w;

    memcpy(&w, p, sizeof(w));
    return w & (NAMEMAP_FOLD * 0x0101010101010101ULL);
}

static ossl_inline uint32_t namemap_fold32(const char *p)
{
    uint32_t w;

    memcpy(&w, p, sizeof(w));
    return w & (NAMEMAP_FOLD * 0x01010101U);
}

/*
 * The folded key of a name shorter than a word, as one word. Given |len|,
 * which the callers hash or compare as well, it determines every character:
 * the two halves of 4 to 7 characters overlap, and so do the first, middle
 * and last of 1 to 3.
 */
static ossl_inline uint64_t namemap_fold_short(const char *p, size_t len)
{
    if (len >= 4)
        return namemap_fold32(p) | (uint64_t)namemap_fold32(p + len - 4) << 32;
    if (len == 0)
        return 0;
    return ((unsigned char)p[0] & NAMEMAP_FOLD)
        | ((unsigned char)p[len >> 1] & NAMEMAP_FOLD) << 8
        | ((unsigned char)p[len - 1] & NAMEMAP_FOLD) << 16;
}

#define NAMEMAP_HASH_MULT 0x9e3779b97f4a7c15ULL

static ossl_inline uint64_t namemap_hash_word(uint64_t h, uint64_t w)
{
    h = (h ^ w) * NAMEMAP_HASH_MULT;
    /* The next word's multiplication must see the high bits of this one */
    return h ^ (h >> 32);
}

/*
 * Hash of the folded key. A name of a word or more is taken a word at a
 * time, the last word ending at the name's end and overlapping the one
 * before it unless the length is a multiple of the word size; the length is
 * hashed too, so that the overlap is unambiguous. The result is mixed, since
 * the table uses the low bits.
 */
static ossl_inline uint64_t namemap_hash(const char *name, size_t keylen)
{
    uint64_t h = keylen * NAMEMAP_HASH_MULT;
    size_t i;

    if (keylen >= sizeof(uint64_t)) {
        for (i = 0; i + sizeof(uint64_t) < keylen; i += sizeof(uint64_t))
            h = namemap_hash_word(h, namemap_fold64(name + i));
        h = namemap_hash_word(h,
            namemap_fold64(name + keylen - sizeof(uint64_t)));
    } else {
        h = namemap_hash_word(h, namemap_fold_short(name, keylen));
    }
    return ossl_hash_mix64(h);
}

static ossl_inline int namemap_key_eq(const NAMEMAP_ENTRY *e, uint64_t hash,
    const char *name, size_t keylen)
{
    size_t i;

    if (e->hash != hash || e->keylen != keylen)
        return 0;
    if (keylen < sizeof(uint64_t))
        return namemap_fold_short(e->name, keylen)
            == namemap_fold_short(name, keylen);
    for (i = 0; i + sizeof(uint64_t) < keylen; i += sizeof(uint64_t))
        if (namemap_fold64(e->name + i) != namemap_fold64(name + i))
            return 0;
    return namemap_fold64(e->name + keylen - sizeof(uint64_t))
        == namemap_fold64(name + keylen - sizeof(uint64_t));
}

/*-
 * The namemap itself
 * ==================
 */

typedef STACK_OF(OPENSSL_STRING) NAMES;

DEFINE_STACK_OF(NAMES)

struct ossl_namemap_st {
    /* Flags */
    unsigned int stored : 1; /* If 1, it's stored in a library context */

    CRYPTO_RWLOCK *lock;
    STACK_OF(NAMES) *numnames;

    TSAN_QUALIFIER int max_number; /* Current max number */

    /*
     * Name->number mapping. Added to under |lock|, held for writing; read
     * without a lock.
     */
    OSSL_HTABLE(namenum) namenum_ht;
};

static void name_string_free(char *name)
{
    OPENSSL_free(OSSL_CONTAINER_OF(name, NAMEMAP_ENTRY, name));
}

static void names_free(NAMES *n)
{
    sk_OPENSSL_STRING_pop_free(n, name_string_free);
}

/* OSSL_LIB_CTX_METHOD functions for a namemap stored in a library context */

void *ossl_stored_namemap_new(OSSL_LIB_CTX *libctx)
{
    OSSL_NAMEMAP *namemap = ossl_namemap_new(libctx);

    if (namemap != NULL)
        namemap->stored = 1;

    return namemap;
}

void ossl_stored_namemap_free(void *vnamemap)
{
    OSSL_NAMEMAP *namemap = vnamemap;

    if (namemap != NULL) {
        /* Pretend it isn't stored, or ossl_namemap_free() will do nothing */
        namemap->stored = 0;
        ossl_namemap_free(namemap);
    }
}

/*-
 * API functions
 * =============
 */

int ossl_namemap_empty(OSSL_NAMEMAP *namemap)
{
#ifdef TSAN_REQUIRES_LOCKING
    /* No TSAN support */
    int rv;

    if (namemap == NULL)
        return 1;

    if (!CRYPTO_THREAD_read_lock(namemap->lock))
        return -1;
    rv = namemap->max_number == 0;
    CRYPTO_THREAD_unlock(namemap->lock);
    return rv;
#else
    /* Have TSAN support */
    return namemap == NULL || tsan_load(&namemap->max_number) == 0;
#endif
}

/*
 * Call the callback for all names in the namemap with the given number.
 * A return value 1 means that the callback was called for all names. A
 * return value of 0 means that the callback was not called for any names.
 */
int ossl_namemap_doall_names(const OSSL_NAMEMAP *namemap, int number,
    void (*fn)(const char *name, void *data),
    void *data)
{
    int i;
    NAMES *names;

    if (namemap == NULL || number <= 0)
        return 0;

    /*
     * We duplicate the NAMES stack under a read lock. Subsequently we call
     * the user function, so that we're not holding the read lock when in user
     * code. This could lead to deadlocks.
     */
    if (!CRYPTO_THREAD_read_lock(namemap->lock))
        return 0;

    names = sk_NAMES_value(namemap->numnames, number - 1);
    if (names != NULL)
        names = sk_OPENSSL_STRING_dup(names);

    CRYPTO_THREAD_unlock(namemap->lock);

    if (names == NULL)
        return 0;

    for (i = 0; i < sk_OPENSSL_STRING_num(names); i++)
        fn(sk_OPENSSL_STRING_value(names, i), data);

    sk_OPENSSL_STRING_free(names);
    return i > 0;
}

/*
 * The number of the name whose key is the first |name_len| characters of
 * |name|, or 0. All of them are read, so there must be no NUL among them.
 */
static ossl_inline int namemap_find(const OSSL_NAMEMAP *namemap,
    const char *name, size_t name_len)
{
    const NAMEMAP_ENTRY *e;
    uint64_t hash;

#ifndef FIPS_MODULE
    if (namemap == NULL)
        namemap = ossl_namemap_stored(NULL);
#endif

    if (namemap == NULL)
        return 0;

    if (name_len > NAMEMAP_NAME_LEN)
        name_len = NAMEMAP_NAME_LEN;

    hash = namemap_hash(name, name_len);
    OSSL_HTABLE_FIND_RCU(e, namenum, &namemap->namenum_ht, hash,
        namemap_key_eq(e, hash, name, name_len));

    return e != NULL ? e->number : 0;
}

int ossl_namemap_name2num(const OSSL_NAMEMAP *namemap, const char *name)
{
    if (name == NULL)
        return 0;
    return namemap_find(namemap, name, strlen(name));
}

int ossl_namemap_name2num_n(const OSSL_NAMEMAP *namemap,
    const char *name, size_t name_len)
{
    char key[NAMEMAP_NAME_LEN];
    const char *end = NULL;

    if (name_len > NAMEMAP_NAME_LEN)
        name_len = NAMEMAP_NAME_LEN;

    /*
     * A name that ends before |name_len| is not read beyond its NUL: what
     * would follow counts as NULs, and the length stays |name_len|.
     */
    if (name == NULL
        || (end = memchr(name, '\0', name_len)) != NULL) {
        memset(key, 0, sizeof(key));
        if (end != NULL)
            memcpy(key, name, end - name);
        name = key;
    }
    return namemap_find(namemap, name, name_len);
}

const char *ossl_namemap_num2name(const OSSL_NAMEMAP *namemap, int number,
    int idx)
{
    NAMES *names;
    const char *ret = NULL;

    if (namemap == NULL || number <= 0)
        return NULL;

    if (!CRYPTO_THREAD_read_lock(namemap->lock))
        return NULL;

    names = sk_NAMES_value(namemap->numnames, number - 1);
    if (names != NULL)
        ret = sk_OPENSSL_STRING_value(names, idx);

    CRYPTO_THREAD_unlock(namemap->lock);

    return ret;
}

/*
 * Add |name| to the names of |number|, or as the first name of a new number
 * if that is 0. The stack takes ownership of the entry that |name| is part
 * of. This function is not thread safe, the namemap must be locked.
 */
static int numname_insert(OSSL_NAMEMAP *namemap, int number, char *name)
{
    NAMES *names;

    if (number > 0) {
        names = sk_NAMES_value(namemap->numnames, number - 1);
        if (!ossl_assert(names != NULL)) {
            /* cannot happen */
            return 0;
        }
    } else {
        /* a completely new entry */
        names = sk_OPENSSL_STRING_new_null();
        if (names == NULL)
            return 0;
    }

    if (number <= 0) {
        /* Reserve the slot first, so that the pushes below cannot fail */
        if (!sk_OPENSSL_STRING_reserve(names, 1)
            || !sk_NAMES_push(namemap->numnames, names)) {
            sk_OPENSSL_STRING_free(names);
            return 0;
        }
        number = sk_NAMES_num(namemap->numnames);
    }

    if (!sk_OPENSSL_STRING_push(names, name))
        return 0;
    return number;
}

/* This function is not thread safe, the namemap must be locked */
static int namemap_add_name(OSSL_NAMEMAP *namemap, int number,
    const char *name)
{
    int ret;
    size_t len = strlen(name);
    NAMEMAP_ENTRY *e;

    /* If it already exists, we don't add it */
    if ((ret = ossl_namemap_name2num(namemap, name)) != 0)
        return ret;

    if ((e = OPENSSL_malloc(sizeof(*e) + len)) == NULL)
        return 0;
    ossl_queue_namenum_init_elem(e);
    memcpy(e->name, name, len + 1);
    e->keylen = len > NAMEMAP_NAME_LEN ? NAMEMAP_NAME_LEN : len;
    e->hash = namemap_hash(name, e->keylen);

    if ((number = numname_insert(namemap, number, e->name)) == 0) {
        OPENSSL_free(e);
        return 0;
    }
    e->number = number;

    /* Using tsan_store alone here is safe since we're under lock */
    tsan_store(&namemap->max_number, number);

    /* Publish the finished entry to the lock-free readers; cannot fail */
    ossl_htable_namenum_add_rcu(&namemap->namenum_ht, e, e->hash);
    return number;
}

int ossl_namemap_add_name(OSSL_NAMEMAP *namemap, int number,
    const char *name)
{
    int tmp_number;

#ifndef FIPS_MODULE
    if (namemap == NULL)
        namemap = ossl_namemap_stored(NULL);
#endif

    if (name == NULL || *name == 0 || namemap == NULL)
        return 0;

    if (!CRYPTO_THREAD_write_lock(namemap->lock))
        return 0;
    tmp_number = namemap_add_name(namemap, number, name);
    CRYPTO_THREAD_unlock(namemap->lock);
    return tmp_number;
}

int ossl_namemap_add_names(OSSL_NAMEMAP *namemap, int number,
    const char *names, const char separator)
{
    char *tmp, *p, *q, *endp;

    /* Check that we have a namemap */
    if (!ossl_assert(namemap != NULL)) {
        ERR_raise(ERR_LIB_CRYPTO, ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if ((tmp = OPENSSL_strdup(names)) == NULL)
        return 0;

    if (!CRYPTO_THREAD_write_lock(namemap->lock)) {
        OPENSSL_free(tmp);
        return 0;
    }
    /*
     * Check that no name is an empty string, and that all names have at
     * most one numeric identity together.
     */
    for (p = tmp; *p != '\0'; p = q) {
        int this_number;
        size_t l;

        if ((q = strchr(p, separator)) == NULL) {
            l = strlen(p); /* offset to \0 */
            q = p + l;
        } else {
            l = q - p; /* offset to the next separator */
            *q++ = '\0';
        }

        if (*p == '\0') {
            ERR_raise(ERR_LIB_CRYPTO, CRYPTO_R_BAD_ALGORITHM_NAME);
            number = 0;
            goto end;
        }

        this_number = ossl_namemap_name2num(namemap, p);

        if (number == 0) {
            number = this_number;
        } else if (this_number != 0 && this_number != number) {
            ERR_raise_data(ERR_LIB_CRYPTO, CRYPTO_R_CONFLICTING_NAMES,
                "\"%s\" has an existing different identity %d (from \"%s\")",
                p, this_number, names);
            number = 0;
            goto end;
        }
    }
    endp = p;

    /* Now that we have checked, register all names */
    for (p = tmp; p < endp; p = q) {
        int this_number;

        q = p + strlen(p) + 1;

        this_number = namemap_add_name(namemap, number, p);
        if (number == 0) {
            number = this_number;
        } else if (this_number != number) {
            ERR_raise_data(ERR_LIB_CRYPTO, ERR_R_INTERNAL_ERROR,
                "Got number %d when expecting %d",
                this_number, number);
            number = 0;
            goto end;
        }
    }

end:
    CRYPTO_THREAD_unlock(namemap->lock);
    OPENSSL_free(tmp);
    return number;
}

/*-
 * Pre-population
 * ==============
 */

#ifndef FIPS_MODULE
#include <openssl/evp.h>

/* The namemap must be write locked */
static int namemap_add_legacy_name(OSSL_NAMEMAP *namemap, int number,
    const char *name)
{
    if (name == NULL || *name == 0)
        return 0;
    return namemap_add_name(namemap, number, name);
}

/*
 * Creates an initial namemap with names found in the legacy method db.
 * The namemap must be write locked.
 */
static void get_legacy_evp_names(int base_nid, int nid, const char *pem_name,
    void *arg)
{
    int num = 0;
    ASN1_OBJECT *obj;

    if (base_nid != NID_undef) {
        num = namemap_add_legacy_name(arg, num, OBJ_nid2sn(base_nid));
        num = namemap_add_legacy_name(arg, num, OBJ_nid2ln(base_nid));
    }

    if (nid != NID_undef) {
        num = namemap_add_legacy_name(arg, num, OBJ_nid2sn(nid));
        num = namemap_add_legacy_name(arg, num, OBJ_nid2ln(nid));
        if ((obj = OBJ_nid2obj(nid)) != NULL) {
            char txtoid[OSSL_MAX_NAME_SIZE];

            if (OBJ_obj2txt(txtoid, sizeof(txtoid), obj, 1) > 0)
                num = namemap_add_legacy_name(arg, num, txtoid);
        }
    }
    if (pem_name != NULL)
        num = namemap_add_legacy_name(arg, num, pem_name);
}

static void get_legacy_cipher_names(const OBJ_NAME *on, void *arg)
{
    const EVP_CIPHER *cipher = (void *)OBJ_NAME_get(on->name, on->type);

    if (cipher != NULL)
        get_legacy_evp_names(NID_undef, EVP_CIPHER_get_type(cipher), NULL, arg);
}

static void get_legacy_md_names(const OBJ_NAME *on, void *arg)
{
    const EVP_MD *md = (void *)OBJ_NAME_get(on->name, on->type);

    if (md != NULL)
        get_legacy_evp_names(NID_undef, EVP_MD_get_type(md), NULL, arg);
}

#ifndef OPENSSL_NO_DEPRECATED_3_6
static void get_legacy_pkey_meth_names(const EVP_PKEY_ASN1_METHOD *ameth,
    void *arg)
{
    int nid = 0, base_nid = 0, flags = 0;
    const char *pem_name = NULL;

    evp_pkey_asn1_get0_info(&nid, &base_nid, &flags, NULL, &pem_name, ameth);
    if (nid != NID_undef) {
        if ((flags & ASN1_PKEY_ALIAS) == 0) {
            switch (nid) {
            case EVP_PKEY_DHX:
                /* We know that the name "DHX" is used too */
                get_legacy_evp_names(0, nid, "DHX", arg);
                /* FALLTHRU */
            default:
                get_legacy_evp_names(0, nid, pem_name, arg);
            }
        } else {
            /*
             * Treat aliases carefully, some of them are undesirable, or
             * should not be treated as such for providers.
             */

            switch (nid) {
            case EVP_PKEY_SM2:
                /*
                 * SM2 is a separate keytype with providers, not an alias for
                 * EC.
                 */
                get_legacy_evp_names(0, nid, pem_name, arg);
                break;
            default:
                /* Use the short name of the base nid as the common reference */
                get_legacy_evp_names(base_nid, nid, pem_name, arg);
            }
        }
    }
}
#endif /* OPENSSL_NO_DEPRECATED_3_6 */
#endif

/*-
 * Constructors / destructors
 * ==========================
 */

OSSL_NAMEMAP *ossl_namemap_stored(OSSL_LIB_CTX *libctx)
{
#ifndef FIPS_MODULE
    int nms;
#endif
    OSSL_NAMEMAP *namemap = ossl_lib_ctx_get_data(libctx, OSSL_LIB_CTX_NAMEMAP_INDEX);

    if (namemap == NULL)
        return NULL;

#ifndef FIPS_MODULE
    nms = ossl_namemap_empty(namemap);
    if (nms < 0) {
        /*
         * Could not get lock to make the count, so maybe internal objects
         * weren't added. This seems safest.
         */
        return NULL;
    }
    if (nms == 1) {
        int num;

        /* Before pilfering, we make sure the legacy database is populated */
        OPENSSL_init_crypto(OPENSSL_INIT_ADD_ALL_CIPHERS
                | OPENSSL_INIT_ADD_ALL_DIGESTS,
            NULL);

        /*
         * The names of one algorithm are added one by one. Hold the lock
         * until all of them are in, so that no other thread sees a namemap
         * that is neither empty nor complete: it would register its own
         * names in between and leave aliases of one algorithm with
         * different numbers.
         */
        if (!CRYPTO_THREAD_write_lock(namemap->lock))
            return NULL;
        if (tsan_load(&namemap->max_number) != 0) {
            /* Another thread got here first */
            CRYPTO_THREAD_unlock(namemap->lock);
            return namemap;
        }

        OBJ_NAME_do_all(OBJ_NAME_TYPE_CIPHER_METH,
            get_legacy_cipher_names, namemap);
        OBJ_NAME_do_all(OBJ_NAME_TYPE_MD_METH,
            get_legacy_md_names, namemap);

        /*
         * Some old providers (<= 3.5) may not have the rsassaPSS alias which
         * may cause problems in some cases. We add it manually here
         */
        num = namemap_add_name(namemap, 0, "RSA-PSS");
        if (num != 0) {
            namemap_add_name(namemap, num, "rsassaPss");
            /* Add other RSA-PSS aliases as well */
            namemap_add_name(namemap, num, "RSASSA-PSS");
            namemap_add_name(namemap, num, "1.2.840.113549.1.1.10");
        }
#ifndef OPENSSL_NO_DEPRECATED_3_6
        {
            int i, end;

            /* We also pilfer data from the legacy EVP_PKEY_ASN1_METHODs */
            for (i = 0, end = evp_pkey_asn1_get_count(); i < end; i++)
                get_legacy_pkey_meth_names(evp_pkey_asn1_get0(i), namemap);
        }
#endif
        CRYPTO_THREAD_unlock(namemap->lock);
    }
#endif

    return namemap;
}

OSSL_NAMEMAP *ossl_namemap_new(OSSL_LIB_CTX *libctx)
{
    OSSL_NAMEMAP *namemap;

    if ((namemap = OPENSSL_zalloc(sizeof(*namemap))) == NULL)
        goto err;
    ossl_htable_namenum_init(&namemap->namenum_ht);

    if ((namemap->lock = CRYPTO_THREAD_lock_new()) == NULL)
        goto err;

    if ((namemap->numnames = sk_NAMES_new_null()) == NULL)
        goto err;

    return namemap;

err:
    ossl_namemap_free(namemap);
    return NULL;
}

void ossl_namemap_free(OSSL_NAMEMAP *namemap)
{
    if (namemap == NULL || namemap->stored)
        return;

    /* The names stacks own the entries of the name->number table */
    sk_NAMES_pop_free(namemap->numnames, names_free);

    CRYPTO_THREAD_lock_free(namemap->lock);
    OPENSSL_free(namemap);
}
