/*
 * Copyright 1995-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#if defined(__TANDEM) && defined(_SPT_MODEL_)
/*
 * These definitions have to come first in SPT due to scoping of the
 * declarations in c99 associated with SPT use of stat.
 */
#include <sys/types.h>
#include <sys/stat.h>
#endif

#include "internal/e_os.h"
#include "internal/cryptlib.h"
#include <stdio.h>
#include <time.h>
#include <errno.h>
#include <sys/types.h>

#ifndef OPENSSL_NO_POSIX_IO
#include <sys/stat.h>
#endif

#include <openssl/x509.h>
#include "crypto/x509.h"
#include "x509_local.h"

struct lookup_dir_hashes_st {
    unsigned long hash;
    int suffix; /* number of the first CRL file not looked at yet */
    int *retry; /* numbers of the CRL files that failed to load */
    int nretry;
};

struct lookup_dir_entry_st {
    char *dir;
    int dir_type;
    STACK_OF(BY_DIR_HASH) *hashes;
};

typedef struct lookup_dir_st {
    BUF_MEM *buffer;
    STACK_OF(BY_DIR_ENTRY) *dirs;
    CRYPTO_RWLOCK *lock;
} BY_DIR;

static int dir_ctrl(X509_LOOKUP *ctx, int cmd, const char *argp, long argl,
    char **retp);

static int new_dir(X509_LOOKUP *lu);
static void free_dir(X509_LOOKUP *lu);
static int add_cert_dir(BY_DIR *ctx, const char *dir, int type);
static int get_cert_by_subject(X509_LOOKUP *xl, X509_LOOKUP_TYPE type,
    const X509_NAME *name, X509_OBJECT *ret);
static int get_cert_by_subject_ex(X509_LOOKUP *xl, X509_LOOKUP_TYPE type,
    const X509_NAME *name, X509_OBJECT *ret,
    OSSL_LIB_CTX *libctx, const char *propq);
static X509_LOOKUP_METHOD x509_dir_lookup = {
    "Load certs from files in a directory",
    new_dir, /* new_item */
    free_dir, /* free */
    NULL, /* init */
    NULL, /* shutdown */
    dir_ctrl, /* ctrl */
    get_cert_by_subject, /* get_by_subject */
    NULL, /* get_by_issuer_serial */
    NULL, /* get_by_fingerprint */
    NULL, /* get_by_alias */
    get_cert_by_subject_ex, /* get_by_subject_ex */
    NULL, /* ctrl_ex */
};

X509_LOOKUP_METHOD *X509_LOOKUP_hash_dir(void)
{
    return &x509_dir_lookup;
}

static int dir_ctrl(X509_LOOKUP *ctx, int cmd, const char *argp, long argl,
    char **retp)
{
    int ret = 0;
    BY_DIR *ld = (BY_DIR *)ctx->method_data;

    switch (cmd) {
    case X509_L_ADD_DIR:
        if (argl == X509_FILETYPE_DEFAULT) {
            const char *dir = ossl_safe_getenv(X509_get_default_cert_dir_env());

            if (dir)
                ret = add_cert_dir(ld, dir, X509_FILETYPE_PEM);
            else
                ret = add_cert_dir(ld, X509_get_default_cert_dir(),
                    X509_FILETYPE_PEM);
            if (!ret) {
                ERR_raise(ERR_LIB_X509, X509_R_LOADING_CERT_DIR);
            }
        } else
            ret = add_cert_dir(ld, argp, (int)argl);
        break;
    }
    return ret;
}

static int new_dir(X509_LOOKUP *lu)
{
    BY_DIR *a = OPENSSL_malloc(sizeof(*a));

    if (a == NULL)
        return 0;

    if ((a->buffer = BUF_MEM_new()) == NULL) {
        ERR_raise(ERR_LIB_X509, ERR_R_BN_LIB);
        goto err;
    }
    a->dirs = NULL;
    a->lock = CRYPTO_THREAD_lock_new();
    if (a->lock == NULL) {
        BUF_MEM_free(a->buffer);
        ERR_raise(ERR_LIB_X509, ERR_R_CRYPTO_LIB);
        goto err;
    }
    lu->method_data = a;
    return 1;

err:
    OPENSSL_free(a);
    return 0;
}

/**
 * Free a hash entry of a lookup directory, with its list of CRL files to
 * try again.
 *
 * @param[in]   hash    the entry to free.
 */
static void by_dir_hash_free(BY_DIR_HASH *hash)
{
    OPENSSL_free(hash->retry);
    OPENSSL_free(hash);
}

static int by_dir_hash_cmp(const BY_DIR_HASH *const *a,
    const BY_DIR_HASH *const *b)
{
    if ((*a)->hash > (*b)->hash)
        return 1;
    if ((*a)->hash < (*b)->hash)
        return -1;
    return 0;
}

static void by_dir_entry_free(BY_DIR_ENTRY *ent)
{
    OPENSSL_free(ent->dir);
    sk_BY_DIR_HASH_pop_free(ent->hashes, by_dir_hash_free);
    OPENSSL_free(ent);
}

static void free_dir(X509_LOOKUP *lu)
{
    BY_DIR *a = (BY_DIR *)lu->method_data;

    sk_BY_DIR_ENTRY_pop_free(a->dirs, by_dir_entry_free);
    BUF_MEM_free(a->buffer);
    CRYPTO_THREAD_lock_free(a->lock);
    OPENSSL_free(a);
}

static int add_cert_dir(BY_DIR *ctx, const char *dir, int type)
{
    int j;
    size_t len;
    const char *s, *ss, *p;

    if (dir == NULL || *dir == '\0') {
        ERR_raise(ERR_LIB_X509, X509_R_INVALID_DIRECTORY);
        return 0;
    }

    s = dir;
    p = s;
    do {
        if ((*p == LIST_SEPARATOR_CHAR) || (*p == '\0')) {
            BY_DIR_ENTRY *ent;

            ss = s;
            s = p + 1;
            len = p - ss;
            if (len == 0)
                continue;
            for (j = 0; j < sk_BY_DIR_ENTRY_num(ctx->dirs); j++) {
                ent = sk_BY_DIR_ENTRY_value(ctx->dirs, j);
                if (strlen(ent->dir) == len && strncmp(ent->dir, ss, len) == 0)
                    break;
            }
            if (j < sk_BY_DIR_ENTRY_num(ctx->dirs))
                continue;
            if (ctx->dirs == NULL) {
                ctx->dirs = sk_BY_DIR_ENTRY_new_null();
                if (!ctx->dirs) {
                    ERR_raise(ERR_LIB_X509, ERR_R_CRYPTO_LIB);
                    return 0;
                }
            }
            ent = OPENSSL_malloc(sizeof(*ent));
            if (ent == NULL)
                return 0;
            ent->dir_type = type;
            ent->hashes = sk_BY_DIR_HASH_new(by_dir_hash_cmp);
            ent->dir = OPENSSL_strndup(ss, len);
            if (ent->dir == NULL || ent->hashes == NULL) {
                by_dir_entry_free(ent);
                return 0;
            }
            if (!sk_BY_DIR_ENTRY_push(ctx->dirs, ent)) {
                by_dir_entry_free(ent);
                ERR_raise(ERR_LIB_X509, ERR_R_CRYPTO_LIB);
                return 0;
            }
        }
    } while (*p++ != '\0');
    return 1;
}

/**
 * Look for a number in a list of numbers.
 *
 * @param[in]   list    the list, |n| numbers; may be NULL if |n| is 0.
 * @param[in]   n       the length of |list|.
 * @param[in]   v       the number to look for.
 * @returns             1 if |v| is in |list|, 0 otherwise.
 */
static int int_list_find(const int *list, int n, int v)
{
    int i;

    for (i = 0; i < n; i++)
        if (list[i] == v)
            return 1;
    return 0;
}

/**
 * Add a number to a list of numbers, unless it is there already.
 *
 * @param[in,out]  list  the list, reallocated to make room for |v|; may
 *                       point to NULL if |*n| is 0.
 * @param[in,out]  n     the length of |*list|, incremented if |v| is added.
 * @param[in]      v     the number to add.
 * @returns              1 on success, 0 on allocation failure, in which
 *                       case |*list| and |*n| are unchanged.
 */
static int int_list_add(int **list, int *n, int v)
{
    int *tmp;

    if (int_list_find(*list, *n, v))
        return 1;
    if ((tmp = OPENSSL_realloc(*list, (*n + 1) * sizeof(**list))) == NULL)
        return 0;
    tmp[(*n)++] = v;
    *list = tmp;
    return 1;
}

/**
 * Build the name of a certificate or CRL file in a lookup directory.
 *
 * @param[out]  b        the buffer for the name, at least long enough for
 *                       the directory name, a separator, the hash, the
 *                       postfix, the number and the terminating NUL.
 * @param[in]   ent      the lookup directory.
 * @param[in]   h        the hash of the subject or issuer name.
 * @param[in]   postfix  "" for a certificate file, "r" for a CRL file.
 * @param[in]   k        the number of the file among those with hash |h|.
 */
static void dir_file_name(BUF_MEM *b, const BY_DIR_ENTRY *ent,
    unsigned long h, const char *postfix, int k)
{
    char c = '/';

#ifdef OPENSSL_SYS_VMS
    c = ent->dir[strlen(ent->dir) - 1];
    if (c != ':' && c != '>' && c != ']') {
        /*
         * If no separator is present, we assume the directory
         * specifier is a logical name, and add a colon.  We really
         * should use better VMS routines for merging things like
         * this, but this will do for now... -- Richard Levitte
         */
        c = ':';
    } else {
        c = '\0';
    }

    if (c == '\0') {
        /*
         * This is special.  When c == '\0', no directory separator
         * should be added.
         */
        snprintf(b->data, b->max,
            "%s%08lx.%s%d", ent->dir, h, postfix, k);
        return;
    }
#endif
    snprintf(b->data, b->max,
        "%s%c%08lx.%s%d", ent->dir, c, h, postfix, k);
}

/**
 * Load the certificates or CRLs in a file of a lookup directory into the
 * store of the lookup.  If the file is there but fails to load, the errors
 * are left on the queue.
 *
 * @param[in]   xl      the lookup.
 * @param[in]   type    X509_LU_X509 to load certificates, X509_LU_CRL to
 *                      load CRLs.
 * @param[in]   ent     the lookup directory, which gives the file type.
 * @param[in]   file    the name of the file.
 * @param[in]   libctx  the library context to load certificates with.
 * @param[in]   propq   the property query to load certificates with.
 * @returns             1 if the file loaded, 0 if it is there but failed to
 *                      load, and -1 if there is no such file.
 */
static int load_dir_file(X509_LOOKUP *xl, X509_LOOKUP_TYPE type,
    const BY_DIR_ENTRY *ent, const char *file,
    OSSL_LIB_CTX *libctx, const char *propq)
{
    int res;
#ifdef OPENSSL_NO_POSIX_IO
    ERR_HANDLE *hdl = ERR_HANDLE_INITIALIZER;
#endif

#ifndef OPENSSL_NO_POSIX_IO
#ifdef _WIN32
#define lstat _stat
#define stat _stat
#endif
    {
        struct stat st;

        if (lstat(file, &st) < 0)
            return -1; /* file does not exist, not even a symlink */
#ifndef _WIN32
        if (stat(file, &st) < 0) {
            /* symlink is broken: following it went wrong */
            ERR_raise_data(ERR_LIB_SYS, errno, "calling stat(%s)", file);
            return 0;
        }
#endif
    }
#else
    ERR_HANDLE_set_mark(&hdl);
#endif
    /*
     * The errors of a file that fails to load are kept on the queue, so they
     * explain a verification that fails.  X509_verify_cert() drops them if it
     * succeeds.
     */
    if (type == X509_LU_X509)
        res = X509_load_cert_file_ex(xl, file, ent->dir_type, libctx, propq);
    else
        res = X509_load_crl_file(xl, file, ent->dir_type);
#ifdef OPENSSL_NO_POSIX_IO
    /* Without stat() a missing file cannot be told from a broken one */
    if (res == 0) {
        ERR_HANDLE_pop_to_mark(&hdl);
        return -1;
    }
    ERR_HANDLE_clear_last_mark(&hdl);
#endif
    return res > 0;
}

/**
 * Look up a certificate by its subject name, or a CRL by its issuer name, in
 * the lookup directories.  Load the files with the hash of the name that
 * have not been looked at yet into the store, and for CRLs those that failed
 * to load before.  A file that fails to load does not stop the scan, and its
 * errors are left on the queue.
 *
 * @param[in]   xl      the lookup.
 * @param[in]   type    X509_LU_X509 or X509_LU_CRL.
 * @param[in]   name    the subject or issuer name.
 * @param[out]  ret     the object found, which the store owns.
 * @param[in]   libctx  the library context to load certificates with.
 * @param[in]   propq   the property query to load certificates with.
 * @returns             1 if an object with |name| is in the store, 0 if not
 *                      or on error.
 */
static int get_cert_by_subject_ex(X509_LOOKUP *xl, X509_LOOKUP_TYPE type,
    const X509_NAME *name, X509_OBJECT *ret,
    OSSL_LIB_CTX *libctx, const char *propq)
{
    BY_DIR *ctx;
    union {
        X509 st_x509;
        X509_CRL crl;
    } data;
    int res, ok = 0;
    int i, j, k;
    int *retry = NULL, *done = NULL, *failed = NULL;
    int nretry, ndone, nfailed;
    unsigned long h;
    BUF_MEM *b = NULL;
    X509_OBJECT stmp, *tmp = NULL;
    const char *postfix = "";

    if (name == NULL)
        return 0;

    stmp.type = type;
    if (type == X509_LU_X509) {
        data.st_x509.cert_info.subject = (X509_NAME *)name; /* won't modify it */
        stmp.data.x509 = &data.st_x509;
    } else if (type == X509_LU_CRL) {
        data.crl.crl.issuer = (X509_NAME *)name; /* won't modify it */
        stmp.data.crl = &data.crl;
        postfix = "r";
    } else {
        ERR_raise(ERR_LIB_X509, X509_R_WRONG_LOOKUP_TYPE);
        goto finish;
    }

    if ((b = BUF_MEM_new()) == NULL) {
        ERR_raise(ERR_LIB_X509, ERR_R_BUF_LIB);
        goto finish;
    }

    ctx = (BY_DIR *)xl->method_data;
    h = X509_NAME_hash_ex(name, libctx, propq, &i);
    if (i == 0)
        goto finish;
    for (i = 0; i < sk_BY_DIR_ENTRY_num(ctx->dirs); i++) {
        BY_DIR_ENTRY *ent;
        int idx;
        BY_DIR_HASH htmp, *hent;

        OPENSSL_free(retry);
        OPENSSL_free(done);
        OPENSSL_free(failed);
        retry = done = failed = NULL;
        nretry = ndone = nfailed = 0;

        ent = sk_BY_DIR_ENTRY_value(ctx->dirs, i);
        j = (int)strlen(ent->dir) + 1 + 8 + 6 + 1 + 1;
        if (!BUF_MEM_grow(b, j)) {
            ERR_raise(ERR_LIB_X509, ERR_R_BUF_LIB);
            goto finish;
        }
        k = 0;
        hent = NULL;
        if (type == X509_LU_CRL && ent->hashes) {
            htmp.hash = h;
            if (!CRYPTO_THREAD_read_lock(ctx->lock))
                goto finish;
            idx = sk_BY_DIR_HASH_find(ent->hashes, &htmp);
            if (idx >= 0) {
                hent = sk_BY_DIR_HASH_value(ent->hashes, idx);
                k = hent->suffix;
                if (hent->nretry > 0) {
                    retry = OPENSSL_memdup(hent->retry,
                        hent->nretry * sizeof(*retry));
                    if (retry == NULL) {
                        CRYPTO_THREAD_unlock(ctx->lock);
                        goto finish;
                    }
                    nretry = hent->nretry;
                }
            }
            CRYPTO_THREAD_unlock(ctx->lock);
        }

        /*
         * Load the CRL files that failed to load on an earlier lookup again.
         * The numbers of those that loaded, or are gone, go to |done|: they
         * need no more retries.
         */
        for (j = 0; j < nretry; j++) {
            dir_file_name(b, ent, h, postfix, retry[j]);
            if (load_dir_file(xl, type, ent, b->data, libctx, propq) != 0
                && !int_list_add(&done, &ndone, retry[j]))
                goto finish;
        }

        /*
         * Load the files not looked at yet.  A file that fails to load does
         * not stop the scan.  The numbers of the CRL files among them go to
         * |failed|, so the next lookups try them again.  Certificate files
         * need no such list: every lookup looks at all of them.
         */
        for (;;) {
            dir_file_name(b, ent, h, postfix, k);
            res = load_dir_file(xl, type, ent, b->data, libctx, propq);
            if (res < 0)
                break;
            if (res == 0 && type == X509_LU_CRL
                && !int_list_add(&failed, &nfailed, k))
                goto finish;
            k++;
        }

        /*
         * we have added it to the cache so now pull it out again
         *
         * Note: quadratic time find here since the objects won't generally be
         *       sorted and sorting the would result in O(n^2 log n) complexity.
         */
        if (k > 0) {
            STACK_OF(X509_OBJECT) *objs;

            if (ossl_x509_store_read_lock(xl->store_ctx) == 0)
                goto finish;
            if (xl->store_ctx->objs_ht != NULL) {
                tmp = ossl_x509_store_ht_get_by_subject(xl->store_ctx, type,
                    name);
            } else if ((objs = xl->store_ctx->objs) != NULL) {
                j = sk_X509_OBJECT_find(objs, &stmp);
                tmp = sk_X509_OBJECT_value(objs, j);
            }
            X509_STORE_unlock(xl->store_ctx);
        } else {
            tmp = NULL;
        }
        /*
         * If a CRL, update the last file suffix added for this, and the CRL
         * files to try again.
         * We don't need to add an entry if k is 0 as this is the initial value.
         * This avoids the need for a write lock and sort operation in the
         * simple case where no CRL is present for a hash.
         */
        if (type == X509_LU_CRL && k > 0) {
            if (!CRYPTO_THREAD_write_lock(ctx->lock))
                goto finish;
            /*
             * Look for entry again in case another thread added an entry
             * first.
             */
            if (hent == NULL) {
                htmp.hash = h;
                idx = sk_BY_DIR_HASH_find(ent->hashes, &htmp);
                hent = sk_BY_DIR_HASH_value(ent->hashes, idx);
            }
            if (hent == NULL) {
                hent = OPENSSL_zalloc(sizeof(*hent));
                if (hent == NULL) {
                    CRYPTO_THREAD_unlock(ctx->lock);
                    ok = 0;
                    goto finish;
                }
                hent->hash = h;
                hent->suffix = k;
                if (!sk_BY_DIR_HASH_push(ent->hashes, hent)) {
                    CRYPTO_THREAD_unlock(ctx->lock);
                    OPENSSL_free(hent);
                    ERR_raise(ERR_LIB_X509, ERR_R_CRYPTO_LIB);
                    ok = 0;
                    goto finish;
                }

                /*
                 * Ensure stack is sorted so that subsequent sk_BY_DIR_HASH_find
                 * will not mutate the stack and therefore require a write lock.
                 */
                sk_BY_DIR_HASH_sort(ent->hashes);
            } else if (hent->suffix < k) {
                hent->suffix = k;
            }

            /*
             * Another thread may have changed the list since we copied it.
             * Remove only what is done here, and add what failed here.  At
             * worst a file that loaded elsewhere gets one needless retry.
             */
            for (j = 0; j < hent->nretry;) {
                if (int_list_find(done, ndone, hent->retry[j]))
                    hent->retry[j] = hent->retry[--hent->nretry];
                else
                    j++;
            }
            for (j = 0; j < nfailed; j++) {
                if (!int_list_add(&hent->retry, &hent->nretry, failed[j])) {
                    CRYPTO_THREAD_unlock(ctx->lock);
                    goto finish;
                }
            }

            CRYPTO_THREAD_unlock(ctx->lock);
        }

        if (tmp != NULL) {
            ok = 1;
            ret->type = tmp->type;
            memcpy(&ret->data, &tmp->data, sizeof(ret->data));
            goto finish;
        }
    }
finish:
    OPENSSL_free(retry);
    OPENSSL_free(done);
    OPENSSL_free(failed);
    BUF_MEM_free(b);
    return ok;
}

static int get_cert_by_subject(X509_LOOKUP *xl, X509_LOOKUP_TYPE type,
    const X509_NAME *name, X509_OBJECT *ret)
{
    return get_cert_by_subject_ex(xl, type, name, ret, NULL, NULL);
}
