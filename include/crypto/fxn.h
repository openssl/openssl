/*
 * Copyright 2025-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OPENSSL_FXN_H
#define OPENSSL_FXN_H
#pragma once

#include <stddef.h>
#include <openssl/opensslconf.h>
#include <openssl/bn_limbs.h>
#include <openssl/crypto.h>
#include <openssl/types.h>
#include "crypto/types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * @type OSSL_FXN_ULONG is the type for the OSSL_FXN limb.  It's made to be
 * compatible with BN_ULONG (quite literally).
 *
 * @def OSSL_FXN_BYTES is defined with the size of OSSL_FXN_ULONG, measured in
 * bytes.  This is mainly useful where 'sizeof(OSSL_FXN_ULONG)' isn't suitable,
 * such as the C pre-processor.
 *
 * @def OSSL_FXN_BITS is defined with the size of OSSL_FXN_ULONG, measured in
 * bits.
 */

#ifdef BN_BYTES
typedef BN_ULONG OSSL_FXN_ULONG;
#define OSSL_FXN_BYTES BN_BYTES
#define OSSL_FXN_BITS (OSSL_FXN_BYTES * 8)
#endif

#ifndef OSSL_FXN_BYTES
#error "OpenSSL doesn't support large numbers on this platform"
#endif

/*
 * For practical reasons, we allow allocating OSSL_FXNs in terms of limbs (what
 * the BIGNUM library calls "words"), bytes and bits.  The number of bytes and
 * bits are rounded up to the number of limbs that can fit them.
 */

/**
 * Allocate an OSSL_FXN in memory.
 *
 * @param[in]   size    The number of limbs for the number itself.
 *                      There's an additional few bytes allocated for bookkeeping.
 * @returns             an OSSL_FXN instance.
 * @retval      NULL    on error.
 */
OSSL_FXN *OSSL_FXN_new_limbs(size_t size);

/**
 * Allocate an OSSL_FXN in secure memory.
 *
 * @param[in]   size    The number of limbs for the number itself.
 *                      There's an additional few bytes allocated for bookkeeping.
 * @returns             an OSSL_FXN instance.
 * @retval      NULL    on error.
 */
OSSL_FXN *OSSL_FXN_secure_new_limbs(size_t size);

/**
 * Allocate an OSSL_FXN in memory.
 *
 * @param[in]   size    The number of bytes for the number itself.
 *                      There's an additional few bytes allocated for bookkeeping.
 * @returns             an OSSL_FXN instance.
 * @retval      NULL    on error.
 */
OSSL_FXN *OSSL_FXN_new_bytes(size_t size);

/**
 * Allocate an OSSL_FXN in secure memory.
 *
 * @param[in]   size    The number of bytes for the number itself.
 *                      There's an additional few bytes allocated for bookkeeping.
 * @returns             an OSSL_FXN instance.
 * @retval      NULL    on error.
 */
OSSL_FXN *OSSL_FXN_secure_new_bytes(size_t size);

/**
 * Allocate an OSSL_FXN in memory.
 *
 * @param[in]   size    The number of bits for the number itself.
 *                      There's an additional few bytes allocated for bookkeeping.
 * @returns             an OSSL_FXN instance.
 * @retval      NULL    on error.
 */
OSSL_FXN *OSSL_FXN_new_bits(size_t size);

/**
 * Allocate an OSSL_FXN in secure memory.
 *
 * @param[in]   size    The number of bits for the number itself.
 *                      There's an additional few bytes allocated for bookkeeping.
 * @returns             an OSSL_FXN instance.
 * @retval      NULL    on error.
 */
OSSL_FXN *OSSL_FXN_secure_new_bits(size_t size);

/**
 * Return the width of an OSSL_FXN, i.e. the number of limbs it was allocated
 * with.  This is the width the OSSL_FXN_*_ctx_size_from_sizes() companions
 * take for each operand.  It depends on the allocation only, not on the
 * value; for the number of significant bits, see OSSL_FXN_num_bits().
 *
 * @param[in]   a       The OSSL_FXN instance, or NULL.
 * @returns             The number of limbs, or 0 if a is NULL (the width an
 *                      absent optional operand is passed as).
 */
size_t OSSL_FXN_size_limbs(const OSSL_FXN *a);

/**
 * Free an OSSL_FXN instance if it was dynamically allocated.
 * Free it securely if it was allocated securely.
 *
 * @param[in]   f       The OSSL_FXN instance to be freed.
 */
void OSSL_FXN_free(OSSL_FXN *f);

/**
 * Cleanse and free an OSSL_FXN instance if it was dynamically allocated.
 * Cleanse and free it securely if it was allocated securely.
 * Merely cleanse it if it was not dynamically allocated.
 *
 * @param[in]   f       The OSSL_FXN instance to be freed.
 */
void OSSL_FXN_clear_free(OSSL_FXN *f);

/**
 * Cleanse the data of an OSSL_FXN instance, effectively making it zero.
 *
 * @param[in]   f       The OSSL_FXN instance to be cleared.
 */
void OSSL_FXN_clear(OSSL_FXN *f);

/**
 * Set an OSSL_FXN to a single-limb word value.
 *
 * @param[out]  a       The destination OSSL_FXN
 * @param[in]   w       The OSSL_FXN_ULONG word
 * @returns             1 on success, 0 on error
 *
 * @note Sets a->d[0] to @p w and zeroes the remaining limbs, so the full
 *       dsize array reflects the value @p w.  If a->dsize is 0 there is no
 *       limb to write and the call fails with
 *       OSSL_FXN_R_RESULT_ARG_TOO_SMALL (OSSL_FXN is fixed-size, so the
 *       destination cannot be grown).  The operation is constant-time with
 *       respect to @p w's value; the only branch is on the operand's public
 *       width (dsize).
 */
int OSSL_FXN_set_word(OSSL_FXN *a, OSSL_FXN_ULONG w);

/**
 * Set an OSSL_FXN to one.
 *
 * @param[out]  a       The destination OSSL_FXN
 * @returns             1 on success, 0 on error
 *
 * @note Equivalent to OSSL_FXN_set_word(a, 1), provided as a named function
 *       for readability at call sites.  Leak profile as for
 *       OSSL_FXN_set_word().
 */
int OSSL_FXN_one(OSSL_FXN *a);

/**
 * Set an OSSL_FXN to zero.
 *
 * @param[out]  a       The destination OSSL_FXN
 * @returns             1 on success, 0 on error
 *
 * @note This is a plain value assignment, not a secure wipe; use
 *       OSSL_FXN_clear() when the limbs may hold secret data and must be wiped
 *       irreversibly.  Equivalent to OSSL_FXN_set_word(a, 0).  Leak profile as
 *       for OSSL_FXN_set_word().
 */
int OSSL_FXN_zero(OSSL_FXN *a);

/**
 * Return a read-only OSSL_FXN holding the value one.
 *
 * @returns     A pointer to statically allocated constant storage holding
 *              a 1-limb OSSL_FXN with the value 1.  Never NULL.
 *
 * @note The returned OSSL_FXN is a view on static constant storage; it must
 *       not be freed, cleared, or written to.  This is a convenience
 *       accessor for operations that need a constant 1 operand without
 *       allocating.
 */
const OSSL_FXN *OSSL_FXN_value_one(void);

/**
 * Copy the contents of one OSSL_FXN instance to another.
 *
 * @param[out]  a       The destination OSSL_FXN
 * @param[in]   b       The source OSSL_FXN
 * @returns             The destination on success, NULL on error.
 *
 * @note The destination must be at least as large as the source.
 * Any limbs beyond the source size are zeroed.
 */
OSSL_FXN *OSSL_FXN_copy(OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Copy the contents of one OSSL_FXN instance to another,
 * normally the shorter one, truncating the high bytes.
 *
 * @param[out]  a       The destination OSSL_FXN
 * @param[in]   b       The source OSSL_FXN
 * @returns             the destination.
 */
OSSL_FXN *OSSL_FXN_copy_truncate(OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Serialise @p a as @p len big-endian bytes into @p out, in constant time.
 *
 * The output width @p len is chosen by the caller (e.g. a field-element or
 * scalar byte length); the low @p len bytes of @p a are written most-
 * significant first.
 *
 * @param[in]   a       The number to serialise
 * @param[out]  out     Buffer of at least @p len bytes
 * @param[in]   len     Number of bytes to write
 * @returns             1 on success, 0 if @p a does not fit in @p len bytes or
 *                      on a NULL argument
 *
 * @note Constant-time: the byte layout depends only on @p len and @p a's
 *       public width, not on its value.
 */
int OSSL_FXN_to_bytes_be(const OSSL_FXN *a, unsigned char *out, size_t len);

/**
 * Load @p len big-endian bytes from @p in into @p r, in constant time.
 *
 * The bytes are read most-significant first and placed in @p r's fixed width; a
 * shorter input is zero-extended.  The value must fit: any input byte beyond
 * @p r's width must be zero, else the call fails, mirroring OSSL_FXN_to_bytes_be().
 *
 * @param[out]  r       The destination, filled to its full width
 * @param[in]   in      Buffer of @p len bytes
 * @param[in]   len     Number of bytes to read
 * @returns             1 on success, 0 if the value does not fit in @p r or on
 *                      a NULL argument
 *
 * @note Constant-time: the layout depends only on @p len and @p r's public
 *       width, not on the bytes' values.
 */
int OSSL_FXN_from_bytes_be(OSSL_FXN *r, const unsigned char *in, size_t len);

/*
 * Sentinel return value for the OSSL_FXN_*_ctx_size_from_nums() and
 * OSSL_FXN_*_ctx_size_from_sizes() families, meaning "this operation needs
 * no context"; the caller may skip the OSSL_FXN_CTX allocation and pass
 * NULL, which such an operation must accept.  This is unambiguous because
 * every genuine arena holds at least one frame, so 1 is smaller than any
 * possible real size.
 */
#define OSSL_FXN_CTX_SIZE_NONE ((size_t)1)

/**
 * Conditionally swap two OSSL_FXN numbers of equal width.
 *
 * @param[in]      condition  Swap if non-zero, leave alone if zero
 * @param[in,out]  a          The first operand
 * @param[in,out]  b          The second operand
 * @returns                   1 on success, 0 on error
 *
 * @note Both operands must have the same width; a mismatch is reported as
 *       OSSL_FXN_R_RESULT_ARG_TOO_SMALL.
 *
 * @note Constant-time in both @p condition and the limb values.
 *       The only control flow branches on the operands' public width.
 */
int OSSL_FXN_consttime_swap(int condition, OSSL_FXN *a, OSSL_FXN *b);

/**
 * Calculate the arena payload size for an OSSL_FXN_CTX.
 *
 * @param[in]   max_n_frames    Maximum number of simultaneously active frames.
 *                              This indicates the expected depth of call stack
 *                              that the resulting OSSL_FXN_CTX will be used in.
 *                              Must be at least 1.
 * @param[in]   max_n_numbers   Maximum number of simultaneously active
 *                              OSSL_FXN.  Must be 0 if and only if
 *                              @p max_n_limbs is 0.
 * @param[in]   max_n_limbs     Maximum number of simultaneously active OSSL_FXN
 *                              limbs.  Must be 0 if and only if
 *                              @p max_n_numbers is 0.
 * @returns                     The arena payload size, in bytes.
 * @retval      0               on arithmetic overflow or invalid argument.
 *
 * The returned size is the value to pass to OSSL_FXN_CTX_new_size() or
 * OSSL_FXN_CTX_secure_new_size().  It does not include sizeof(OSSL_FXN_CTX).
 */
size_t OSSL_FXN_CTX_size(size_t max_n_frames, size_t max_n_numbers,
    size_t max_n_limbs);

/**
 * Allocate a new OSSL_FXN_CTX, given a set of input numbers.
 *
 * @param[in]   libctx          OpenSSL library context, retained and returned
 *                              by OSSL_FXN_CTX_get0_libctx()
 * @param[in]   max_n_frames    Maximum number of simultaneously active frames.
 *                              This indicates the expected depth of call stack
 *                              that the resulting OSSL_FXN_CTX will be used in.
 * @param[in]   max_n_numbers   Maximum number of simultaneously active
 *                              OSSL_FXN.
 * @param[in]   max_n_limbs     Maximum number of simultaneously active OSSL_FXN
 *                              limbs.
 * @returns                     An allocated OSSL_FXN_CTX, or NULL on error.
 */
OSSL_FXN_CTX *OSSL_FXN_CTX_new(OSSL_LIB_CTX *libctx, size_t max_n_frames,
    size_t max_n_numbers, size_t max_n_limbs);

/**
 * Allocate a new OSSL_FXN_CTX with a given arena payload size.
 *
 * @param[in]   libctx          OpenSSL library context, retained and returned
 *                              by OSSL_FXN_CTX_get0_libctx()
 * @param[in]   size            Arena payload size in bytes, typically from
 *                              OSSL_FXN_CTX_size().  A size of 0 is the error
 *                              return of OSSL_FXN_CTX_size() and is treated as
 *                              an error here too.
 * @returns                     An allocated OSSL_FXN_CTX, or NULL on error.
 */
OSSL_FXN_CTX *OSSL_FXN_CTX_new_size(OSSL_LIB_CTX *libctx, size_t size);

/**
 * Allocate a new OSSL_FXN_CTX in secure memory, given a set of input numbers.
 * Other than allocating in secure memory, this function does exactly the same
 * thing as OSSL_FXN_CTX_new().
 *
 * @param[in]   libctx          OpenSSL library context, retained and returned
 *                              by OSSL_FXN_CTX_get0_libctx()
 * @param[in]   max_n_frames    Maximum number of simultaneously active frames.
 *                              This indicates the expected depth of call stack
 *                              that the resulting OSSL_FXN_CTX will be used in.
 * @param[in]   max_n_numbers   Maximum number of simultaneously active
 *                              OSSL_FXN.
 * @param[in]   max_n_limbs     Maximum number of simultaneously active OSSL_FXN
 *                              limbs.
 * @returns                     An allocated OSSL_FXN_CTX, or NULL on error.
 */
OSSL_FXN_CTX *OSSL_FXN_CTX_secure_new(OSSL_LIB_CTX *libctx, size_t max_n_frames,
    size_t max_n_numbers, size_t max_n_limbs);

/**
 * Allocate a new OSSL_FXN_CTX in secure memory with a given arena payload size.
 *
 * @param[in]   libctx          OpenSSL library context, retained and returned
 *                              by OSSL_FXN_CTX_get0_libctx()
 * @param[in]   size            Arena payload size in bytes, typically from
 *                              OSSL_FXN_CTX_size().  A size of 0 is treated as
 *                              an error, as in OSSL_FXN_CTX_new_size().
 * @returns                     An allocated OSSL_FXN_CTX, or NULL on error.
 */
OSSL_FXN_CTX *OSSL_FXN_CTX_secure_new_size(OSSL_LIB_CTX *libctx, size_t size);

/**
 * Report the peak number of frames, numbers, and limbs that were
 * simultaneously active during the lifetime of the OSSL_FXN_CTX.
 * This can be used to determine suitable arena parameters for a
 * given workload.
 *
 * @param[in]   ctx             The OSSL_FXN_CTX to query.  This may be NULL.
 * @param[out]  peak_n_frames   Peak number of simultaneously active frames
 * @param[out]  peak_n_numbers  Peak number of simultaneously active OSSL_FXNs
 * @param[out]  peak_n_limbs    Peak total limbs across all active OSSL_FXNs
 *
 * Any of the out parameters may be NULL.  If ctx is NULL, all out
 * parameters that are non-NULL are set to 0.
 */
void OSSL_FXN_CTX_peak_usage(const OSSL_FXN_CTX *ctx, size_t *peak_n_frames,
    size_t *peak_n_numbers, size_t *peak_n_limbs);

/**
 * Return the library context the OSSL_FXN_CTX was created with.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX to query.  This may be NULL.
 * @returns             The library context, or NULL (which denotes the
 *                      global default) if @p ctx is NULL or was created
 *                      without one.
 */
OSSL_LIB_CTX *OSSL_FXN_CTX_get0_libctx(const OSSL_FXN_CTX *ctx);

/**
 * Free an OSSL_FXN_CTX.
 *
 * The whole context allocation, including the arena and everything that
 * was carved out of it, is cleansed before being freed, so clearing of
 * temporary numbers comes for free with the freeing of the context.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX to be freed.  This may be NULL.
 */
void OSSL_FXN_CTX_free(OSSL_FXN_CTX *ctx);

/**
 * Start a new OSSL_FXN_CTX frame.  This *must* be called by any function
 * that wants to get a temporary OSSL_FXN from the OSSL_FXN_CTX.  The function
 * call this must also clean up with a OSSL_FXN_CTX_end() call.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX to start the frame in.
 * @returns             Ownership token of the started frame, NULL on error.
 *                      It aims to prevent the use of another’s frame.
 *                      This token must be passed to OSSL_FXN_CTX_get_limbs(),
 *                      OSSL_FXN_CTX_get_bytes(), OSSL_FXN_CTX_get_bits() and
 *                      OSSL_FXN_CTX_end().
 */
const void *OSSL_FXN_CTX_start(OSSL_FXN_CTX *ctx);

/**
 * End the last OSSL_FXN_CTX frame, resetting back to the previous
 * frame.  If a function called OSSL_FXN_CTX_start(), it *must* call
 * this function before returning.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX to start the frame in.
 * @param[in]   token   Ownership token returned by OSSL_FXN_CTX_start().
 * @returns             1 on success, 0 on error.
 *
 * @note The token parameter is validated but not used for choosing a
 * frame; only the most recent frame can be ended. Passing an incorrect
 * token indicates a programming error and the function will fail.
 * If NULL is passed, nothing will be done but the function will return 1.
 */
int OSSL_FXN_CTX_end(OSSL_FXN_CTX *ctx, const void *token);

/**
 * Get a suitably sized OSSL_FXN from an OSSL_FXN_CTX.
 *
 * The number is allocated in the most recent frame, which must be the one
 * owned by the caller.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX
 * @param[in]   token   Ownership token returned by OSSL_FXN_CTX_start()
 *                      for the current frame.
 * @param[in]   limbs   The desired size of the resulting OSSL_FXN,
 *                      in number of limbs.
 * @returns             an OSSL_FXN pointer on success, NULL on error.
 *
 * @note Passing a token that does not belong to the most recent frame
 * (for example, because the caller forgot to call OSSL_FXN_CTX_start()
 * and would thus allocate in its caller's frame) is a programming error
 * and the function will fail.
 */
OSSL_FXN *OSSL_FXN_CTX_get_limbs(OSSL_FXN_CTX *ctx, const void *token,
    size_t limbs);

/**
 * Get a suitably sized OSSL_FXN from an OSSL_FXN_CTX.
 *
 * The number is allocated in the most recent frame, which must be the one
 * owned by the caller.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX
 * @param[in]   token   Ownership token returned by OSSL_FXN_CTX_start()
 *                      for the current frame.
 * @param[in]   bytes   The desired size of the resulting OSSL_FXN,
 *                      in number of bytes.
 * @returns             an OSSL_FXN pointer on success, NULL on error.
 *
 * @note Passing a token that does not belong to the most recent frame
 * (for example, because the caller forgot to call OSSL_FXN_CTX_start()
 * and would thus allocate in its caller's frame) is a programming error
 * and the function will fail.
 */
OSSL_FXN *OSSL_FXN_CTX_get_bytes(OSSL_FXN_CTX *ctx, const void *token,
    size_t bytes);

/**
 * Get a suitably sized OSSL_FXN from an OSSL_FXN_CTX.
 *
 * The number is allocated in the most recent frame, which must be the one
 * owned by the caller.
 *
 * @param[in]   ctx     The OSSL_FXN_CTX
 * @param[in]   token   Ownership token returned by OSSL_FXN_CTX_start()
 *                      for the current frame.
 * @param[in]   bits    The desired size of the resulting OSSL_FXN,
 *                      in number of bits.
 * @returns             an OSSL_FXN pointer on success, NULL on error.
 *
 * @note Passing a token that does not belong to the most recent frame
 * (for example, because the caller forgot to call OSSL_FXN_CTX_start()
 * and would thus allocate in its caller's frame) is a programming error
 * and the function will fail.
 */
OSSL_FXN *OSSL_FXN_CTX_get_bits(OSSL_FXN_CTX *ctx, const void *token,
    size_t bits);

/*
 * Arithmetic functions treat the OSSL_FXN 'd' array as a large 2's complement
 * unsigned integer, least significant limb first.  All carrys or borrows are
 * extended in the result and otherwise ignored.  This makes OSSL_FXN functions
 * act just like operations on C unsigned integer types, but at a larger scale.
 */

/**
 * Return the number of significant bits in an OSSL_FXN number.
 *
 * @param[in]   a       The operand
 * @returns             The number of significant bits, or zero if a is zero
 */
size_t OSSL_FXN_num_bits(const OSSL_FXN *a);

/**
 * Compare two OSSL_FXN numbers as unsigned integers.
 *
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @returns             1 if a > b, -1 if a < b, 0 if a == b
 */
int OSSL_FXN_cmp(const OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Test whether bit @p n is set in @p a.
 *
 * @param[in]   a       The operand
 * @param[in]   n       The bit index (0 = least significant)
 * @returns             1 if bit @p n of @p a is set, 0 otherwise.
 *
 * @note An out-of-range index (n >= the operand's width in bits) reads as
 *       0.  The only control flow branches on the operand's public width
 *       (its dsize), not on limb values; the returned value is the bit
 *       itself, which is the information the caller asked for.
 */
int OSSL_FXN_is_bit_set(const OSSL_FXN *a, size_t n);

/**
 * Clear bit @p n of @p a.
 *
 * @param[in,out]  a    The operand
 * @param[in]      n    The bit index (0 = least significant)
 * @returns             1 on success, 0 on error
 *
 * @note An out-of-range index (n >= the operand's width in bits) leaves
 *       @p a unchanged and fails with
 *       OSSL_FXN_R_RESULT_ARG_TOO_SMALL (OSSL_FXN is fixed-size, so the
 *       operand cannot be grown to reach @p n).  The only control flow
 *       branches on the operand's public width (its dsize) and on the
 *       caller-chosen index @p n, not on limb values; whether the bit was
 *       previously set is not revealed.
 */
int OSSL_FXN_clear_bit(OSSL_FXN *a, size_t n);

/**
 * Test whether the unsigned value of @p a equals the single-limb word @p w.
 *
 * @param[in]   a       The operand
 * @param[in]   w       The OSSL_FXN_ULONG word to compare against
 * @returns             1 if the unsigned value of @p a equals @p w, 0 otherwise
 *
 * @note Control flow branches only on the operand's public width (its dsize),
 *       not on limb values; the returned value is the equality test the caller
 *       asked for.
 */
int OSSL_FXN_is_word(const OSSL_FXN *a, OSSL_FXN_ULONG w);

/**
 * Return the least significant limb of @p a.
 *
 * @param[in]   a       The operand
 * @returns             The least significant limb of @p a, or 0 when @p a has
 *                      no limbs
 *
 * @note The only control flow branches on the operand's public width (its
 *       dsize), not on limb values; the returned value is the limb itself,
 *       which is the information the caller asked for.
 */
OSSL_FXN_ULONG OSSL_FXN_get_word(const OSSL_FXN *a);

/**
 * Set bit @p pos (0 = least significant) of @p a, by absolute position.
 *
 * @param[in,out]  a    The OSSL_FXN to modify
 * @param[in]      pos  The absolute bit position to set
 * @returns             1 on success, 0 on error
 *
 * @note No expansion: an out-of-range position (@p pos >= the operand's width
 *       in bits) is an error (OSSL_FXN_R_RESULT_ARG_TOO_SMALL), not an implicit
 *       grow.  The only control flow branches on the operand's public width
 *       (its dsize), not on limb values.
 */
int OSSL_FXN_set_bit(OSSL_FXN *a, size_t pos);

/**
 * Compute @p a mod @p w for a single-limb word @p w.
 *
 * @param[in]   a       The operand
 * @param[in]   w       The OSSL_FXN_ULONG modulus word
 * @returns             @p a mod @p w, or (OSSL_FXN_ULONG)-1 when @p w is 0
 *
 * @note Control flow branches on the operand's public width (its dsize)
 *       and on @p w (a zero test and, without a double-width type, the
 *       fast/slow path selection); @p w is presumably always public.  Limb
 *       values never affect control flow: the slow path's reduction steps
 *       are constant-time masks.
 */
OSSL_FXN_ULONG OSSL_FXN_mod_word(const OSSL_FXN *a, OSSL_FXN_ULONG w);

/**
 * Test whether @p a is zero.
 *
 * @param[in]   a       The operand
 * @returns             1 if @p a is zero, 0 otherwise
 *
 * @note Equivalent to OSSL_FXN_is_word(a, 0), provided as a named predicate for
 *       readability at call sites.  Leak profile as for OSSL_FXN_is_word():
 *       branches only on the operand's public width (its dsize).
 */
int OSSL_FXN_is_zero(const OSSL_FXN *a);

/**
 * Test whether @p a is one.
 *
 * @param[in]   a       The operand
 * @returns             1 if @p a is one, 0 otherwise
 *
 * @note Equivalent to OSSL_FXN_is_word(a, 1), provided as a named predicate for
 *       readability at call sites.  Leak profile as for OSSL_FXN_is_word():
 *       branches only on the operand's public width (its dsize).
 */
int OSSL_FXN_is_one(const OSSL_FXN *a);

/**
 * Test whether @p a is odd.
 *
 * @param[in]   a       The operand
 * @returns             the least significant bit of @p a (1 if odd, 0 if even)
 *
 * @note The only control flow branches on the operand's public width (its
 *       dsize), not on limb values; the returned value is the bit itself,
 *       which is the information the caller asked for.
 */
int OSSL_FXN_is_odd(const OSSL_FXN *a);

/*-
 * Top/bottom selectors for OSSL_FXN_rand() / OSSL_FXN_priv_rand().  These are
 * caller-chosen public parameters (not secrets); OSSL_FXN_rand() branches on
 * them to shape the top and bottom bits of the result.  Each TOP_* value is
 * the number of high bits to force to 1 (0 = unconstrained, 1, 2), matching
 * the BOTTOM_* numbering (0 = unconstrained, 1 = force the low bit).
 */
#define OSSL_FXN_RAND_TOP_ANY 0
#define OSSL_FXN_RAND_TOP_ONE 1
#define OSSL_FXN_RAND_TOP_TWO 2
#define OSSL_FXN_RAND_BOTTOM_ANY 0
#define OSSL_FXN_RAND_BOTTOM_ODD 1

/**
 * Fill @p rnd with @p bits random bits.
 *
 * @param[out]  rnd       The OSSL_FXN for the result
 * @param[in]   bits      The number of random bits to generate
 * @param[in]   top       Top-bit selector (OSSL_FXN_RAND_TOP_*)
 * @param[in]   bottom    Bottom-bit selector (OSSL_FXN_RAND_BOTTOM_*)
 * @param[in]   strength  The private strength of the generated bytes
 * @param[in]   libctx    The OpenSSL library context (for the DRBG)
 * @returns               1 on success, 0 on error
 *
 * Draws from the public DRBG pool via RAND_bytes_ex().  The library context
 * is taken directly as @p libctx.  The random bytes are drawn straight into
 * rnd->d (no intermediate buffer) and the top/bottom/mask constraints are
 * applied as limb value operations; a @p rnd too small for @p bits is
 * reported as OSSL_FXN_R_RESULT_ARG_TOO_SMALL rather than grown.  Leak
 * profile as for OSSL_FXN_priv_rand().
 */
int OSSL_FXN_rand(OSSL_FXN *rnd, size_t bits, int top, int bottom,
    size_t strength, OSSL_LIB_CTX *libctx);

/**
 * Fill @p rnd with @p bits random bits from the private DRBG pool.
 *
 * @param[out]  rnd       The OSSL_FXN for the result
 * @param[in]   bits      The number of random bits to generate
 * @param[in]   top       Top-bit selector (OSSL_FXN_RAND_TOP_*)
 * @param[in]   bottom    Bottom-bit selector (OSSL_FXN_RAND_BOTTOM_*)
 * @param[in]   strength  The private strength of the generated bytes
 * @param[in]   libctx    The OpenSSL library context (for the DRBG)
 * @returns               1 on success, 0 on error
 *
 * Draws from the private (non-forward-linkable) DRBG pool via
 * RAND_priv_bytes_ex().  This is the private counterpart of OSSL_FXN_rand();
 * the public/private pool selection is exposed as separate functions rather
 * than a flag argument.  Control flow branches only on @p bits, @p top,
 * @p bottom (all caller-chosen, public) and on the byte-draw return value,
 * never on the random bytes themselves; the returned value is the random
 * number the caller asked for.
 *
 * @note See ossl_fxn_rand() in crypto/fxn/fxn_rand.c for the byte-to-limb
 *       shaping mechanics.
 */
int OSSL_FXN_priv_rand(OSSL_FXN *rnd, size_t bits, int top, int bottom,
    size_t strength, OSSL_LIB_CTX *libctx);

/**
 * Generate 0 <= r < range.
 *
 * @param[out]  r         The OSSL_FXN for the result
 * @param[in]   range     The exclusive upper bound (must be non-zero)
 * @param[in]   strength  The private strength of the generated bytes
 * @param[in]   libctx    The OpenSSL library context (for the DRBG)
 * @returns               1 on success, 0 on error
 *
 * Draws from the public DRBG pool.  OSSL_FXN is unsigned, so no sign
 * rejection is performed.  The loop iteration count leaks the magnitude of
 * @p range via OSSL_FXN_num_bits() and the rejection probability.
 *
 * The destination @p r must be sized to hold at least
 * OSSL_FXN_num_bits(@p range) bits.  Sizing @p r to hold one extra bit
 * (OSSL_FXN_num_bits(@p range) + 1) additionally enables the optimized
 * "range = 100..._2" path, which draws n + 1 bits; an exactly-sized @p r
 * (room for exactly OSSL_FXN_num_bits(@p range) bits) uses standard n-bit
 * rejection sampling instead.  An @p r too small for
 * OSSL_FXN_num_bits(@p range) bits fails with OSSL_FXN_R_RESULT_ARG_TOO_SMALL.
 */
int OSSL_FXN_rand_range(OSSL_FXN *r, const OSSL_FXN *range, size_t strength,
    OSSL_LIB_CTX *libctx);

/**
 * Generate 0 <= r < range from the private DRBG pool.
 *
 * @param[out]  r         The OSSL_FXN for the result
 * @param[in]   range     The exclusive upper bound (must be non-zero)
 * @param[in]   strength  The private strength of the generated bytes
 * @param[in]   libctx    The OpenSSL library context (for the DRBG)
 * @returns               1 on success, 0 on error
 *
 * Draws from the private DRBG pool.  Leak profile and destination sizing
 * as for OSSL_FXN_rand_range().
 */
int OSSL_FXN_priv_rand_range(OSSL_FXN *r, const OSSL_FXN *range,
    size_t strength, OSSL_LIB_CTX *libctx);

/**
 * Shift an OSSL_FXN number left by n bits.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   n       The number of bits to shift
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_lshift(OSSL_FXN *r, const OSSL_FXN *a, int n);

/**
 * Shift an OSSL_FXN number left by one bit.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_lshift1(OSSL_FXN *r, const OSSL_FXN *a);

/**
 * Shift an OSSL_FXN number right by n bits.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   n       The number of bits to shift
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_rshift(OSSL_FXN *r, const OSSL_FXN *a, int n);

/**
 * Shift an OSSL_FXN number right by one bit.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_rshift1(OSSL_FXN *r, const OSSL_FXN *a);

/*-
 * Context sizing companions (OSSL_FXN_*_ctx_size_from_*())
 * -------------------------------------------------------
 *
 * An OSSL_FXN_CTX holds one preallocated memory block, the arena, from
 * which operators take their temporary OSSL_FXN numbers.  Every operator
 * function that takes a caller-supplied OSSL_FXN_CTX argument comes with
 * a pair of companions, declared right after the operator.  A companion
 * calculates the arena payload size, in bytes, that the corresponding
 * operator function needs; the result is suitable to pass to
 * OSSL_FXN_CTX_new_size() or OSSL_FXN_CTX_secure_new_size().  A companion
 * may also return OSSL_FXN_CTX_SIZE_NONE when the operator needs no context
 * at all, and returns 0 on arithmetic overflow or invalid input.
 *
 * The two companions differ in how they get the operands:
 *
 * - *_ctx_size_from_nums() takes the same sort of arguments as its
 *   operator function, apart from the OSSL_FXN_CTX argument itself, so
 *   the caller can size the context with the same operands at hand.
 *
 * - *_ctx_size_from_sizes() takes the operand widths (dsize, in limbs)
 *   in place of the OSSL_FXN operands, and the width of the modulus in
 *   place of an OSSL_FXN_MONT_CTX, so the caller can size the context
 *   before the operands exist.  The width of an existing OSSL_FXN is
 *   available through OSSL_FXN_size_limbs().  An optional (NULL-able)
 *   operand that is absent is passed as width 0.  Where the operator's
 *   budget depends on whether operands alias each other, which widths
 *   cannot tell, the aliased case is budgeted whenever the widths allow it.
 *
 * Except where aliasing matters, *_ctx_size_from_nums() is a wrapper
 * around *_ctx_size_from_sizes() and gives the same result.
 *
 * The companions are designed to be nestable: an operator that calls
 * other operators computes its own budget from the called operators'
 * *_ctx_size_from_sizes() companions (combined with the
 * ossl_fxn_ctx_add_size() and ossl_fxn_ctx_max_size() composition helpers,
 * see crypto/fxn_intern.h).  A companion must therefore only consider the
 * *widths* of the arguments it gets, never the limb values.  When the
 * operator's runtime path branches on an operand value, the companion
 * budgets that branch conservatively; over-allocation is safe.
 *
 * TODO(FIXNUM): not all companions follow the signature pattern strictly
 * -- the Montgomery companions take a non-const OSSL_FXN *r,
 * OSSL_FXN_gcd_ctx_size_from_nums() has no r parameter at all, and the NULL-r
 * conventions differ between functions.  Whether to clean these up is
 * left open.
 */

/**
 * Keep the low @p n bits of @p a and clear every bit at position @p n and
 * above, in place and in constant time.
 *
 * @param[in,out]  a    The number to mask
 * @param[in]      n    Number of low bits to keep; must be below @p a's
 *                      width
 * @returns             1 on success, 0 if @p n is negative, at or beyond @p a's
 *                      width, or on a NULL argument
 *
 * On failure an error is raised: ERR_R_PASSED_NULL_PARAMETER for a NULL @p a,
 * OSSL_FXN_R_INVALID_SHIFT for a negative @p n, or OSSL_FXN_R_BITS_TOO_SMALL
 * when @p a has fewer than @p n bits.
 *
 * @note Constant-time: the masking depends only on @p n and @p a's public
 *       width, not on its value.  The counterpart of
 *       ossl_bn_mask_bits_fixed_top().
 */
int OSSL_FXN_mask_bits(OSSL_FXN *a, int n);

/**
 * Calculate the greatest common divisor of two OSSL_FXN numbers.  Truncates
 * the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_gcd(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_gcd() needs.
 *
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_gcd_ctx_size_from_nums(const OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Calculate the arena payload size that OSSL_FXN_gcd() needs, from the operand
 * widths alone.
 *
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_gcd_ctx_size_from_sizes(size_t a_dsize, size_t b_dsize);

/**
 * Add two OSSL_FXN numbers.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_add(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Add an OSSL_FXN_ULONG word to an OSSL_FXN numbers.
 *
 * @param[in,out]  a    The OSSL_FXN to add the word to
 * @param[in]      w    The OSSL_FXN_ULONG word
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_add_word(OSSL_FXN *a, OSSL_FXN_ULONG w);

/**
 * Subtract two OSSL_FXN numbers.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_sub(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Subtract an OSSL_FXN_ULONG word from an OSSL_FXN numbers.
 *
 * @param[in,out]  a    The OSSL_FXN to subtract the word from
 * @param[in]      w    The OSSL_FXN_ULONG word
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_sub_word(OSSL_FXN *a, OSSL_FXN_ULONG w);

/**
 * Multiply two OSSL_FXN numbers.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mul(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mul() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mul_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b);

/**
 * Calculate the arena payload size that OSSL_FXN_mul() needs, from the operand
 * widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 *
 * The operands are not at hand, so the size is budgeted as if |r| aliases |a|
 * or |b| whenever the widths allow it.  It may thus exceed
 * OSSL_FXN_mul_ctx_size_from_nums()'s result.
 */
size_t OSSL_FXN_mul_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t b_dsize);

/**
 * Divide two OSSL_FXN numbers.  Truncates the result to fit in q and r.
 *
 * @param[out]  q       The OSSL_FXN for the quotient
 * @param[out]  r       The OSSL_FXN for the remainder
 * @param[in]   n       The first operand (numerator)
 * @param[in]   d       The second operand (denominator)
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_div(OSSL_FXN *q, OSSL_FXN *r, const OSSL_FXN *n, const OSSL_FXN *d,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_div() needs.
 *
 * @param[in]   q       The OSSL_FXN for the quotient, or NULL when
 *                      only the remainder is of interest.
 * @param[in]   r       The OSSL_FXN for the remainder
 * @param[in]   n       The first operand (numerator)
 * @param[in]   d       The second operand (denominator)
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * When q is NULL, the size is computed for the modulo case, i.e. as if
 * only the remainder is produced.
 */
size_t OSSL_FXN_div_ctx_size_from_nums(const OSSL_FXN *q, const OSSL_FXN *r,
    const OSSL_FXN *n, const OSSL_FXN *d);

/**
 * Calculate the arena payload size that OSSL_FXN_div() needs, from the operand
 * widths alone.
 *
 * @param[in]   q_dsize  The width of the quotient, in limbs, or 0 if
 *                       absent
 * @param[in]   r_dsize  The width of the remainder, in limbs, or 0 if
 *                       absent
 * @param[in]   n_dsize  The width of the numerator, in limbs
 * @param[in]   d_dsize  The width of the denominator, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 *
 * When q_dsize is 0, the size is computed for the modulo case, i.e. as if only
 * the remainder is produced.
 */
size_t OSSL_FXN_div_ctx_size_from_sizes(
    size_t q_dsize, size_t r_dsize, size_t n_dsize, size_t d_dsize);

/**
 * Add two OSSL_FXN numbers modulo m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_add(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_add() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_add_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_add() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_add_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t b_dsize, size_t m_dsize);

/**
 * Add two OSSL_FXN numbers modulo m.  This is a quick variant that may be
 * used if both a and b are less than m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_add_quick(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    const OSSL_FXN *m);

/**
 * Subtract two OSSL_FXN numbers modulo m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_sub(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_sub() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_sub_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_sub() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 *
 * The operands are not at hand, so the size is budgeted as if |r| aliases |m|
 * whenever the widths allow it.  It may thus exceed
 * OSSL_FXN_mod_sub_ctx_size_from_nums()'s result.
 */
size_t OSSL_FXN_mod_sub_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t b_dsize, size_t m_dsize);

/**
 * Subtract two OSSL_FXN numbers modulo m.  This is a quick variant that may
 * be used if a is less than m and b is of the same bit width as m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_sub_quick(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    const OSSL_FXN *m);

/**
 * Multiply two OSSL_FXN numbers modulo m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_mul(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_mul() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_mul_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_mul() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 *
 * The operands are not at hand, so the size covers the squaring path taken when
 * |a| aliases |b| whenever the widths allow it.  It may thus exceed
 * OSSL_FXN_mod_mul_ctx_size_from_nums()'s result.
 */
size_t OSSL_FXN_mod_mul_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t b_dsize, size_t m_dsize);

/**
 * Square an OSSL_FXN number modulo m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   m       The modulus
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_sqr(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_sqr() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_sqr_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_sqr() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_sqr_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t m_dsize);

/**
 * Left shift an OSSL_FXN number by 1 bit, modulo m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   m       The modulus
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_lshift1(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_lshift1() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_lshift1_ctx_size_from_nums(
    const OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_lshift1() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs, or 0 if
 *                       absent
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_lshift1_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t m_dsize);

/**
 * Left shift an OSSL_FXN number by 1 bit, modulo m.  This is a quick
 * variant that may be used if a is less than m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   m       The modulus
 * @returns             1 on success, 0 on error
 *
 * @note Constant-time: nothing depends on @p a's value, only on the widths.
 */
int OSSL_FXN_mod_lshift1_quick(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *m);

/**
 * Left shift an OSSL_FXN number by n bits, modulo m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   n       The number of bits to shift
 * @param[in]   m       The modulus
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mod_lshift(OSSL_FXN *r, const OSSL_FXN *a, int n, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_lshift() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   n       The number of bits to shift
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_lshift_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    int n, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_lshift() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs
 * @param[in]   n        The number of bits to shift by
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_lshift_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, int n, size_t m_dsize);

/**
 * Left shift an OSSL_FXN number by n bits, modulo m.  This is a quick
 * variant that may be used if a is less than m.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   n       The number of bits to shift
 * @param[in]   m       The modulus
 * @returns             1 on success, 0 on error
 *
 * @note Constant-time: nothing depends on @p a's value, only on @p n and the
 *       widths.
 */
int OSSL_FXN_mod_lshift_quick(OSSL_FXN *r, const OSSL_FXN *a, int n,
    const OSSL_FXN *m);

/**
 * Calculate modulo of two OSSL_FXN numbers.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the remainder
 * @param[in]   n       The first operand (numerator)
 * @param[in]   d       The second operand (denominator)
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 *
 * @note This function has the same requirements on ctx as OSSL_FXN_div().
 *       It is equivalent to OSSL_FXN_div(NULL, r, n, d, ctx).
 */
static inline int OSSL_FXN_mod(OSSL_FXN *r, const OSSL_FXN *n, const OSSL_FXN *d,
    OSSL_FXN_CTX *ctx)
{
    return OSSL_FXN_div(NULL, r, n, d, ctx);
}

/**
 * Calculate the arena payload size that OSSL_FXN_mod() needs.
 *
 * @param[in]   r       The OSSL_FXN for the remainder
 * @param[in]   n       The numerator
 * @param[in]   d       The denominator
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * This is a thin wrapper around OSSL_FXN_div_ctx_size_from_nums() with a NULL
 * quotient, since OSSL_FXN_mod() is itself a wrapper around OSSL_FXN_div().
 */
static inline size_t OSSL_FXN_mod_ctx_size_from_nums(const OSSL_FXN *r,
    const OSSL_FXN *n, const OSSL_FXN *d)
{
    return OSSL_FXN_div_ctx_size_from_nums(NULL, r, n, d);
}

/**
 * Calculate the arena payload size that OSSL_FXN_mod() needs, from the operand
 * widths alone.
 *
 * @param[in]   r_dsize  The width of the remainder, in limbs, or 0
 *                       if absent
 * @param[in]   n_dsize  The width of the numerator, in limbs
 * @param[in]   d_dsize  The width of the denominator, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 *
 * This is a thin wrapper around OSSL_FXN_div_ctx_size_from_sizes() with no
 * quotient, since OSSL_FXN_mod() is itself a wrapper around OSSL_FXN_div().
 */
static inline size_t OSSL_FXN_mod_ctx_size_from_sizes(size_t r_dsize,
    size_t n_dsize, size_t d_dsize)
{
    return OSSL_FXN_div_ctx_size_from_sizes(0, r_dsize, n_dsize, d_dsize);
}

/**
 * Calculate the modular multiplicative inverse of |a| modulo |n|, i.e. a
 * value |r| such that  r * a == 1  (mod n), with 0 <= r < n.
 *
 * The call fails with OSSL_FXN_R_NO_INVERSE when |a| and |n| are not
 * coprime, or when |n| is degenerate (0 or 1): modulo 0 the relation
 * r * a == 1 is never satisfiable, and modulo 1 the multiplicative
 * identity is not representable as a residue in [0, n).
 *
 * @param[out]  r       The OSSL_FXN for the result.  Truncates high
 *                      limbs if too small, zero-pads if too large.
 * @param[in]   a       The operand.
 * @param[in]   n       The modulus.  Must be greater than 1.
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error.
 */
int OSSL_FXN_mod_inverse(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *n,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_inverse() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   n       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_inverse_ctx_size_from_nums(
    const OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *n);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_inverse() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs
 * @param[in]   n_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_inverse_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t n_dsize);

/**
 * Calculate the modular multiplicative inverse of |a| modulo the prime
 * |m|, i.e. a value |r| such that  r * a == 1  (mod m), computed as
 * a^(m-2) mod m with the Montgomery fixed-window exponentiation
 * OSSL_FXN_mod_exp_mont().
 *
 * Where OSSL_FXN_mod_inverse() reveals the operands' magnitudes through
 * its iteration count, this function is constant-time with respect to
 * |a|: the exponent m - 2 derives from the modulus alone and is public
 * in all intended uses, and what may leak is limited to the operand
 * widths and the modulus.  It is suitable for inverting secrets when
 * the modulus is known to be prime.
 *
 * |m| must be an odd prime.  An even modulus (including 0 and the
 * prime 2) is rejected; a composite odd modulus makes the result
 * garbage, not an error; m == 1 yields 0.  a == 0 (mod m) yields 0,
 * which is not an inverse -- callers are expected to handle that
 * case, typically with a retry / reject loop.  The constant-time
 * property requires |a| reduced mod m and m-wide; an unreduced |a|
 * is still handled correctly, but not in constant time.
 *
 * @param[out]  r        The OSSL_FXN for the result.  Truncates high
 *                       limbs if too small, zero-pads if too large.
 *                       May alias |a|, must not alias |m|.
 * @param[in]   a        The operand.
 * @param[in]   m        The modulus.  Must be an odd prime.
 * @param[in]   ctx      A context to get temporary OSSL_FXN
 *                       instances from, sized per
 *                       OSSL_FXN_mod_inverse_prime_ctx_size_from_nums()
 *                       or
 *                       OSSL_FXN_mod_inverse_prime_ctx_size_from_sizes().
 * @param[in]   in_mont  A reusable Montgomery context for |m|, or NULL
 *                       to have this function build and free its own.
 *                       When non-NULL it is borrowed (used as-is, never
 *                       freed here) and its modulus must be |m|.
 * @returns              1 on success, 0 on error.
 */
int OSSL_FXN_mod_inverse_prime(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *m,
    OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *in_mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_inverse_prime() needs.
 *
 * @param[in]   r        The OSSL_FXN for the result
 * @param[in]   a        The operand
 * @param[in]   m        The modulus
 * @param[in]   in_mont  The Montgomery context to be passed to
 *                       OSSL_FXN_mod_inverse_prime(), or NULL if it
 *                       will be called without one.
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 *
 * The returned size includes any frame budget needed by
 * OSSL_FXN_mod_inverse_prime().
 */
size_t OSSL_FXN_mod_inverse_prime_ctx_size_from_nums(const OSSL_FXN *r,
    const OSSL_FXN *a, const OSSL_FXN *m, OSSL_FXN_MONT_CTX *in_mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_inverse_prime() needs,
 * from the operand widths alone.
 *
 * @param[in]   r_dsize        The width of the result, in limbs, or 0 if
 *                             absent
 * @param[in]   a_dsize        The width of the operand, in limbs
 * @param[in]   m_dsize        The width of the modulus, in limbs
 * @param[in]   in_mont_dsize  The width of the modulus of the
 *                             Montgomery context to be passed to
 *                             OSSL_FXN_mod_inverse_prime(), in limbs, or 0 if
 *                             it will be called without one.  A non-zero
 *                             width other than |m_dsize| is invalid input.
 * @returns                    The arena payload size, in bytes.
 * @retval      0              on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_inverse_prime_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t m_dsize, size_t in_mont_dsize);

/**
 * Calculate  a^p mod m  (modular exponentiation).  Odd moduli use the
 * Montgomery fixed-window path; even moduli fall through to the simple
 * sliding-window path.  See the
 * implementation in crypto/fxn/fxn_exp.c for the constant-time profile and
 * the dispatcher scaffold (even-modulus reciprocal remaindering is not
 * wired in yet).
 *
 * @param[out]  r       The OSSL_FXN for the result.  As for all OSSL_FXN
 *                      operations, the destination width is the
 *                      caller's choice: if smaller than the modulus,
 *                      the result is truncated; if larger, it is
 *                      zero-padded.  |r| must not alias |m|.
 * @param[in]   a       The base.
 * @param[in]   p       The exponent.
 * @param[in]   m       The modulus.  Must be non-zero.
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error.
 *
 * @note The Montgomery path (odd moduli) is constant-time with respect to
 *       the exponent's value; the simple path (even moduli) is not -- do
 *       not use it for secret exponents.  See the implementation in
 *       crypto/fxn/fxn_exp.c.
 *
 * @note This function currently requires that the OSSL_FXN_CTX is sized per
 *       OSSL_FXN_mod_exp_ctx_size_from_nums() or
 *       OSSL_FXN_mod_exp_ctx_size_from_sizes().
 */
int OSSL_FXN_mod_exp(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The base
 * @param[in]   p       The exponent
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * It budgets the larger of the Montgomery (odd modulus) and simple (even
 * modulus) paths, keeping the sizing width-only; see fxn_exp.c.
 */
size_t OSSL_FXN_mod_exp_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *p, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the base, in limbs
 * @param[in]   p_dsize  The width of the exponent, in limbs
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t p_dsize, size_t m_dsize);

/**
 * Calculate  a^p mod m  with the simple sliding-window algorithm.
 * This is the entry point that OSSL_FXN_mod_exp() dispatches to for even
 * moduli.
 *
 * @param[out]  r       The OSSL_FXN for the result.  Destination width
 *                      is the caller's choice: if smaller than the
 *                      modulus, the result is truncated; if larger,
 *                      zero-padded.  |r| must not alias |m|.
 * @param[in]   a       The base.
 * @param[in]   p       The exponent.
 * @param[in]   m       The modulus.  Must be non-zero.
 * @param[in]   ctx     A context to get temporary OSSL_FXN instances
 *                      from, sized per
 *                      OSSL_FXN_mod_exp_simple_ctx_size_from_nums() or
 *                      OSSL_FXN_mod_exp_simple_ctx_size_from_sizes().
 * @returns             1 on success, 0 on error.
 *
 * @note This path is not constant-time per se; do not use it for secret
 *       exponents.  See the implementation in crypto/fxn/fxn_exp.c.
 */
int OSSL_FXN_mod_exp_simple(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp_simple() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The base
 * @param[in]   p       The exponent
 * @param[in]   m       The modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_simple_ctx_size_from_nums(
    const OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p, const OSSL_FXN *m);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp_simple() needs, from
 * the operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the base, in limbs
 * @param[in]   p_dsize  The width of the exponent, in limbs, or 0 if
 *                       absent
 * @param[in]   m_dsize  The width of the modulus, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_simple_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t p_dsize, size_t m_dsize);

/**
 * Calculate  a^p mod m  with the Montgomery fixed-window algorithm.
 * This is the Montgomery entry point that OSSL_FXN_mod_exp() dispatches to for
 * odd moduli; callers that perform many exponentiations against the same
 * modulus may call it directly and pass a reused OSSL_FXN_MONT_CTX to amortise
 * the RR / n0 setup, mirroring BN_mod_exp_mont().
 *
 * @param[out]  r        The OSSL_FXN for the result.  Destination width
 *                       is the caller's choice: if smaller than the
 *                       modulus, the result is truncated; if larger,
 *                       zero-padded.  |r| must not alias |m|.
 * @param[in]   a        The base.
 * @param[in]   p        The exponent.
 * @param[in]   m        The modulus.  Must be odd and non-zero.
 * @param[in]   ctx      A context to get temporary OSSL_FXN instances
 *                       from, sized per
 *                       OSSL_FXN_mod_exp_mont_ctx_size_from_nums() or
 *                       OSSL_FXN_mod_exp_mont_ctx_size_from_sizes().
 * @param[in]   in_mont  A reusable Montgomery context for |m|, or NULL
 *                       to have this function build and free its own.
 *                       When non-NULL it is borrowed (used as-is, never
 *                       freed here) and its modulus must be |m|.
 * @returns              1 on success, 0 on error.
 *
 * @note This path is constant-time with respect to the exponent's value:
 *       fixed-width windows over the exponent's full width, a fixed-size
 *       power table, and value-masked table selection, or, where they
 *       apply, the RSAZ kernels, which are alike in this.  What may leak
 *       is limited to the operand widths and properties of the modulus
 *       (its parity and whether its top bit is set), not its value; see
 *       the constant-time profile note in crypto/fxn/fxn_exp.c.
 */
int OSSL_FXN_mod_exp_mont(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *p,
    const OSSL_FXN *m, OSSL_FXN_CTX *ctx, OSSL_FXN_MONT_CTX *in_mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp_mont() needs.
 *
 * Sizes only the Montgomery fixed-window path.
 *
 * @param[in]   r        The OSSL_FXN for the result
 * @param[in]   a        The base
 * @param[in]   p        The exponent
 * @param[in]   m        The modulus
 * @param[in]   in_mont  The Montgomery context to be passed to
 *                       OSSL_FXN_mod_exp_mont(), or NULL if it will be
 *                       called without one.
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_mont_ctx_size_from_nums(const OSSL_FXN *r,
    const OSSL_FXN *a, const OSSL_FXN *p, const OSSL_FXN *m,
    OSSL_FXN_MONT_CTX *in_mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp_mont() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize        The width of the result, in limbs, or 0 if
 *                             absent
 * @param[in]   a_dsize        The width of the base, in limbs
 * @param[in]   p_dsize        The width of the exponent, in limbs
 * @param[in]   m_dsize        The width of the modulus, in limbs
 * @param[in]   in_mont_dsize  The width of the modulus of the
 *                             Montgomery context to be passed to
 *                             OSSL_FXN_mod_exp_mont(), in limbs, or 0 if it
 *                             will be called without one.  A non-zero width
 *                             other than |m_dsize| is invalid input.
 * @returns                    The arena payload size, in bytes.
 * @retval      0              on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_mont_ctx_size_from_sizes(size_t r_dsize,
    size_t a_dsize, size_t p_dsize, size_t m_dsize, size_t in_mont_dsize);

/**
 * Calculate two independent exponentiations  r1 = a1^p1 mod m1  and
 * r2 = a2^p2 mod m2, with the semantics of OSSL_FXN_mod_exp_mont() for
 * each, mirroring BN_mod_exp_mont_consttime_x2().  On processors with
 * AVX512_IFMA or AVX-IFMA, moduli of the same 1024, 1536 or 2048 bits with
 * exponents of the moduli's widths are exponentiated together, which is
 * notably faster; this suits the two prime-modulus exponentiations of an
 * RSA CRT private-key operation.
 *
 * @param[out]  r1        The OSSL_FXN for the first result.  It must not
 *                        alias |r2|, |m1| or |m2|.
 * @param[in]   a1        The first base.
 * @param[in]   p1        The first exponent.
 * @param[in]   m1        The first modulus.  Must be odd and non-zero.
 * @param[in]   in_mont1  A reusable Montgomery context for |m1|, or NULL.
 *                        When non-NULL it is borrowed and its modulus
 *                        must be |m1|.
 * @param[out]  r2        The OSSL_FXN for the second result.  It must not
 *                        alias |r1|, |m1| or |m2|.
 * @param[in]   a2        The second base.
 * @param[in]   p2        The second exponent.
 * @param[in]   m2        The second modulus.  Must be odd and non-zero.
 * @param[in]   in_mont2  A reusable Montgomery context for |m2|, or NULL,
 *                        as for |in_mont1|.
 * @param[in]   ctx       A context to get temporary OSSL_FXN instances
 *                        from, sized per
 *                        OSSL_FXN_mod_exp_mont_x2_ctx_size_from_nums() or
 *                        OSSL_FXN_mod_exp_mont_x2_ctx_size_from_sizes().
 * @returns               1 on success, 0 on error.
 *
 * @note Constant-time as OSSL_FXN_mod_exp_mont().  Which implementation
 *       runs depends on the operand widths, whether each modulus's top bit
 *       is set, and the processor only.
 */
int OSSL_FXN_mod_exp_mont_x2(OSSL_FXN *r1, const OSSL_FXN *a1,
    const OSSL_FXN *p1, const OSSL_FXN *m1, OSSL_FXN_MONT_CTX *in_mont1,
    OSSL_FXN *r2, const OSSL_FXN *a2, const OSSL_FXN *p2, const OSSL_FXN *m2,
    OSSL_FXN_MONT_CTX *in_mont2, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp_mont_x2() needs.
 *
 * @param[in]   r1        The OSSL_FXN for the first result
 * @param[in]   a1        The first base
 * @param[in]   p1        The first exponent
 * @param[in]   m1        The first modulus
 * @param[in]   in_mont1  The first Montgomery context to be passed to
 *                        OSSL_FXN_mod_exp_mont_x2(), or NULL
 * @param[in]   r2        The OSSL_FXN for the second result
 * @param[in]   a2        The second base
 * @param[in]   p2        The second exponent
 * @param[in]   m2        The second modulus
 * @param[in]   in_mont2  The second Montgomery context to be passed to
 *                        OSSL_FXN_mod_exp_mont_x2(), or NULL
 * @returns               The arena payload size, in bytes.
 * @retval      0         on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_mont_x2_ctx_size_from_nums(const OSSL_FXN *r1,
    const OSSL_FXN *a1, const OSSL_FXN *p1, const OSSL_FXN *m1,
    OSSL_FXN_MONT_CTX *in_mont1,
    const OSSL_FXN *r2, const OSSL_FXN *a2, const OSSL_FXN *p2,
    const OSSL_FXN *m2, OSSL_FXN_MONT_CTX *in_mont2);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_exp_mont_x2() needs,
 * from the operand widths alone.
 *
 * @param[in]   r1_dsize        The width of the first result, in limbs, or
 *                              0 if absent
 * @param[in]   a1_dsize        The width of the first base, in limbs
 * @param[in]   p1_dsize        The width of the first exponent, in limbs
 * @param[in]   m1_dsize        The width of the first modulus, in limbs
 * @param[in]   in_mont1_dsize  The width of the first Montgomery context's
 *                              modulus, in limbs, or 0 if none
 * @param[in]   r2_dsize        The width of the second result, in limbs,
 *                              or 0 if absent
 * @param[in]   a2_dsize        The width of the second base, in limbs
 * @param[in]   p2_dsize        The width of the second exponent, in limbs
 * @param[in]   m2_dsize        The width of the second modulus, in limbs
 * @param[in]   in_mont2_dsize  The width of the second Montgomery context's
 *                              modulus, in limbs, or 0 if none
 * @returns                     The arena payload size, in bytes.
 * @retval      0               on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_exp_mont_x2_ctx_size_from_sizes(size_t r1_dsize,
    size_t a1_dsize, size_t p1_dsize, size_t m1_dsize, size_t in_mont1_dsize,
    size_t r2_dsize, size_t a2_dsize, size_t p2_dsize, size_t m2_dsize,
    size_t in_mont2_dsize);

/**
 * Compute the Kronecker symbol (a/b).
 *
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             The Kronecker symbol (a/b): 1, -1, or 0 (0 when a and
 *                      b are not coprime).  When b is prime, 1 means a is a
 *                      quadratic residue mod b and -1 that it is not; for
 *                      composite b, a result of 1 does not imply that a is a
 *                      quadratic residue mod b.
 * @retval      -2      on error (-1, 0, and 1 are all valid results).
 *
 * Uses Cohen's algorithm 1.4.10 (Jacobi/Kronecker symbol).  OSSL_FXN is
 * unsigned, so sign stays at the BIGNUM boundary.  Not constant-time:
 * branches on values throughout, as needed by mod-sqrt's non-residue search.
 */
int OSSL_FXN_kronecker(const OSSL_FXN *a, const OSSL_FXN *b, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_kronecker() needs.
 *
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * Two temporaries of max(a, b) limbs are needed, plus the nested
 * OSSL_FXN_mod() call in the loop body.
 */
size_t OSSL_FXN_kronecker_ctx_size_from_nums(const OSSL_FXN *a, const OSSL_FXN *b);

/**
 * Calculate the arena payload size that OSSL_FXN_kronecker() needs, from the
 * operand widths alone.
 *
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_kronecker_ctx_size_from_sizes(size_t a_dsize, size_t b_dsize);

/**
 * Compute a square root of @p a modulo @p p.
 *
 * @param[out]  ret     The OSSL_FXN for the result (caller-sized,
 *                      non-NULL).
 * @param[in]   a       The operand.
 * @param[in]   p       The prime modulus.
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error.
 *
 * Computes @p ret such that ret^2 == a (mod p) using the Tonelli/Shanks
 * algorithm.  @p p must be prime, otherwise an error or an incorrect result
 * is returned.  OSSL_FXN is unsigned, so @p p is |p| and @p a is reduced by
 * OSSL_FXN_mod(); sign stays at the BIGNUM boundary.  Not constant-time:
 * branches on values throughout, including mod-sqrt's non-residue search.
 *
 * @note OSSL_FXN requires a non-NULL writable @p ret.  The computed root is
 *       truncated or zero-padded into the caller-sized destination.
 */
int OSSL_FXN_mod_sqrt(OSSL_FXN *ret, const OSSL_FXN *a, const OSSL_FXN *p,
    OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_sqrt() needs.
 *
 * @param[in]   ret     The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   p       The prime modulus
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * Seven temporaries of p->dsize limbs are needed, plus the nested calls
 * (mod_exp, mod_sqr, mod_mul, mod, kronecker).
 */
size_t OSSL_FXN_mod_sqrt_ctx_size_from_nums(const OSSL_FXN *ret, const OSSL_FXN *a,
    const OSSL_FXN *p);

/**
 * Calculate the arena payload size that OSSL_FXN_mod_sqrt() needs, from the
 * operand widths alone.
 *
 * @param[in]   ret_dsize  The width of the result, in limbs, or 0 if
 *                         absent
 * @param[in]   a_dsize    The width of the operand, in limbs
 * @param[in]   p_dsize    The width of the modulus, in limbs
 * @returns                The arena payload size, in bytes.
 * @retval      0          on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mod_sqrt_ctx_size_from_sizes(
    size_t ret_dsize, size_t a_dsize, size_t p_dsize);

/**
 * Calculate the square of one OSSL_FXN number.  Truncates the result to fit in r.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_sqr(OSSL_FXN *r, const OSSL_FXN *a, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_sqr() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_sqr_ctx_size_from_nums(const OSSL_FXN *r, const OSSL_FXN *a);

/**
 * Calculate the arena payload size that OSSL_FXN_sqr() needs, from the operand
 * widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs
 * @param[in]   a_dsize  The width of the operand, in limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_sqr_ctx_size_from_sizes(size_t r_dsize, size_t a_dsize);

/**
 * Allocate a Montgomery context without a modulus, for use with
 * OSSL_FXN_MONT_CTX_init().  Until it is initialized, the only other valid
 * operation on it is OSSL_FXN_MONT_CTX_free().
 *
 * @param[in]   limbs   The widest modulus the context is to hold, in limbs
 * @returns             An allocated OSSL_FXN_MONT_CTX, or NULL on error.
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_new_limbs(size_t limbs);

/**
 * Same as OSSL_FXN_MONT_CTX_new_limbs(), but allocates from the secure heap.
 * The context is cleared when freed.  For secret moduli.
 *
 * @param[in]   limbs   The widest modulus the context is to hold, in limbs
 * @returns             An allocated OSSL_FXN_MONT_CTX, or NULL on error.
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_secure_new_limbs(size_t limbs);

/**
 * Initialize an allocated Montgomery context for modulus mod.  It may be
 * called repeatedly on the same context, each time replacing the modulus,
 * whose width may differ from the previous one's.
 *
 * @param[in,out]  ctx  The Montgomery context
 * @param[in]      mod  The modulus, odd and no wider than @p ctx was
 *                      allocated for.  It must not be the one @p ctx holds.
 * @returns             1 on success, 0 on error, with @p ctx unchanged.
 */
int OSSL_FXN_MONT_CTX_init(OSSL_FXN_MONT_CTX *ctx, const OSSL_FXN *mod);

/**
 * Allocate a Montgomery context of modulus mod's width and initialize it for
 * mod.  It comes from the secure heap if mod does.
 *
 * @param[in]   mod     The modulus
 * @returns             An allocated OSSL_FXN_MONT_CTX, or NULL on error.
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_new(const OSSL_FXN *mod);

/**
 * Thread-safe lazy initialization of a shared Montgomery context cache.
 *
 * @param[in,out]  pmont  The cache slot to read / fill
 * @param[in]      lock   A read/write lock guarding @p pmont
 * @param[in]      mod    The modulus
 * @returns               The cached Montgomery context for @p mod, or NULL on
 *                        error.  The returned pointer remains owned by
 *                        @p pmont; the caller must not free it.
 *
 * @note If @p pmont already holds a context, it is returned unchanged;
 *       whether it was initialized for @p mod is the caller's
 *       responsibility.  Otherwise a context is built for @p mod outside
 *       the lock (so concurrent lazy inits on the same slot duplicate the
 *       work rather than serialize on it) and published under a write
 *       lock; the loser of the race discards its work and returns the
 *       winner's context.  Leak profile as for OSSL_FXN_MONT_CTX_new().
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_set_locked(OSSL_FXN_MONT_CTX **pmont,
    CRYPTO_RWLOCK *lock, const OSSL_FXN *mod);

/**
 * Free a Montgomery context.
 *
 * @param[in]   ctx     The context to be freed. This may be NULL.
 */
void OSSL_FXN_MONT_CTX_free(OSSL_FXN_MONT_CTX *ctx);

/**
 * Make a copy of a Montgomery context
 *
 * @param[in]   ctx     The context to be duplicated.
 * @returns             a copy of this context, or NULL on error.
 */
OSSL_FXN_MONT_CTX *OSSL_FXN_MONT_CTX_dup(OSSL_FXN_MONT_CTX *ctx);

/**
 * Get the modulus of a Montgomery context.  Its width is the width that the
 * strict-width Montgomery functions require of their operands.
 *
 * @param[in]   mont    The Montgomery context
 * @returns             The modulus, owned by @p mont, or NULL if @p mont is
 *                      NULL.
 */
const OSSL_FXN *OSSL_FXN_MONT_CTX_get0_modulus(const OSSL_FXN_MONT_CTX *mont);

/**
 * Fulfil the Montgomery multiplication.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   mont    The Montgomery context
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 *
 * @note A timing side-channel may leak limb-size misalignment or whether the
 * input operands exceed the modulus. However, this leakage is non-critical and
 * acceptable from a security perspective.
 */
int OSSL_FXN_mul_mont(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mul_mont() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result (can be NULL)
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   mont    The Montgomery context
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * If `r == NULL`, the returned size is calculated as if @p r has the same size
 * as the modulus.
 */
size_t OSSL_FXN_mul_mont_ctx_size_from_nums(
    OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b, OSSL_FXN_MONT_CTX *mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mul_mont() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the first operand, in limbs
 * @param[in]   b_dsize  The width of the second operand, in limbs
 * @param[in]   n_dsize  The width of the Montgomery modulus mont->N, in
 *                       limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mul_mont_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t b_dsize, size_t n_dsize);

/**
 * Fulfil the Montgomery multiplication. This is a quick variant that may be
 * used if @p r, @p a, @p b, and @p mont->N are of the same size, and
 * @p a and @p b are less than @p mont->N
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   mont    The Montgomery context
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_mul_mont_quick(OSSL_FXN *r, const OSSL_FXN *a, const OSSL_FXN *b,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mul_mont_quick() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result
 * @param[in]   a       The first operand
 * @param[in]   b       The second operand
 * @param[in]   mont    The Montgomery context
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * All parameters except @p mont can be NULL.
 */
size_t OSSL_FXN_mul_mont_quick_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    const OSSL_FXN *b, OSSL_FXN_MONT_CTX *mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mul_mont_quick() needs, from
 * the operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the first operand, in limbs, or 0
 *                       if
 *                       absent
 * @param[in]   b_dsize  The width of the second operand, in limbs, or 0
 *                       if absent
 * @param[in]   n_dsize  The width of the Montgomery modulus mont->N, in
 *                       limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mul_mont_quick_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t b_dsize, size_t n_dsize);

/**
 * Convert a number to Montgomery representation: r = a * R mod N,
 * where R = 2^(length of N in bits).
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   mont    The Montgomery context
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 *
 * @note This function requires that @p r and @p mont->N are of
 * the same size.
 *
 * A timing side-channel may leak limb-size misalignment or whether @p a
 * exceeds the modulus. However, this leakage is non-critical and acceptable
 * from a security perspective.
 */
int OSSL_FXN_to_mont(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_to_mont() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result (can be NULL)
 * @param[in]   a       The operand
 * @param[in]   mont    The Montgomery context
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * If `r == NULL`, the returned size is calculated as if @p r has the same
 * size as the modulus.
 */
size_t OSSL_FXN_to_mont_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont);

/**
 * Calculate the arena payload size that OSSL_FXN_to_mont() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs
 * @param[in]   n_dsize  The width of the Montgomery modulus mont->N, in
 *                       limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_to_mont_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t n_dsize);

/**
 * Convert a number to Montgomery representation: r = a * R mod N.  This is
 * a quick, constant-time variant of OSSL_FXN_to_mont() that may be used if
 * @p r, @p a, and @p mont->N are of the same size, and @p a is less than
 * @p mont->N.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   mont    The Montgomery context
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_to_mont_quick(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_to_mont_quick() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result (can be NULL)
 * @param[in]   a       The operand (can be NULL)
 * @param[in]   mont    The Montgomery context
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_to_mont_quick_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont);

/**
 * Calculate the arena payload size that OSSL_FXN_to_mont_quick() needs, from
 * the operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs, or 0 if
 *                       absent
 * @param[in]   n_dsize  The width of the Montgomery modulus mont->N, in
 *                       limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_to_mont_quick_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t n_dsize);

/**
 * Convert a number from Montgomery representation: r = a * R^(-1) mod N,
 * where R = 2^(length of N in bits).
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   mont    The Montgomery context
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 *
 * @note This function requires that @p r and @p mont->N are of the same
 * size.  @p a may be the same size, in which case it need not be fully
 * reduced modulo @p mont->N; any value that fits that limb width (sometimes
 * called "almost reduced") is accepted.  @p a may also be up to twice that
 * size, provided its value is less than @p mont->N * R.  The result is fully
 * reduced.
 */
int OSSL_FXN_from_mont(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_from_mont() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result (can be NULL)
 * @param[in]   a       The operand (can be NULL)
 * @param[in]   mont    The Montgomery context
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_from_mont_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont);

/**
 * Calculate the arena payload size that OSSL_FXN_from_mont() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs, at most
 *                       twice n_dsize, or 0 if absent
 * @param[in]   n_dsize  The width of the Montgomery modulus mont->N, in
 *                       limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_from_mont_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t n_dsize);

/**
 * Reduce a number modulo the Montgomery modulus in constant time:
 * r = a mod N, computed as two Montgomery reductions rather than a division.
 *
 * @param[out]  r       The OSSL_FXN for the result
 * @param[in]   a       The operand
 * @param[in]   mont    The Montgomery context
 * @param[in]   ctx     A context to get temporary OSSL_FXN
 *                      instances from.
 * @returns             1 on success, 0 on error
 *
 * @note @p r must have the same size as @p mont->N.  @p a may be narrower,
 * or up to twice that size provided its value is less than @p mont->N * R.
 * See OSSL_FXN_mont_reduce_ctx_size_from_nums() or
 * OSSL_FXN_mont_reduce_ctx_size_from_sizes() for the arena requirement.
 */
int OSSL_FXN_mont_reduce(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont, OSSL_FXN_CTX *ctx);

/**
 * Calculate the arena payload size that OSSL_FXN_mont_reduce() needs.
 *
 * @param[in]   r       The OSSL_FXN for the result (can be NULL)
 * @param[in]   a       The operand
 * @param[in]   mont    The Montgomery context
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mont_reduce_ctx_size_from_nums(OSSL_FXN *r, const OSSL_FXN *a,
    OSSL_FXN_MONT_CTX *mont);

/**
 * Calculate the arena payload size that OSSL_FXN_mont_reduce() needs, from the
 * operand widths alone.
 *
 * @param[in]   r_dsize  The width of the result, in limbs, or 0 if
 *                       absent
 * @param[in]   a_dsize  The width of the operand, in limbs; at most
 *                       twice n_dsize
 * @param[in]   n_dsize  The width of the Montgomery modulus mont->N, in
 *                       limbs
 * @returns              The arena payload size, in bytes.
 * @retval      0        on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_mont_reduce_ctx_size_from_sizes(
    size_t r_dsize, size_t a_dsize, size_t n_dsize);

/**
 * Generate a probable prime of @p bits bits.  When @p safe is nonzero, a
 * safe prime is generated ((p-1)/2 is also prime).  When @p add is not
 * NULL, the result satisfies ret % @p add == @p rem (or
 * ret % @p add == (safe ? 3 : 1) when @p rem is NULL).
 *
 * @param[out]  ret     The destination; must have room for @p bits
 *                      bits.
 * @param[in]   bits    The desired size of the prime, in bits
 * @param[in]   safe    Nonzero to generate a safe prime
 * @param[in]   add     Optional residue modulus, or NULL
 * @param[in]   rem     Optional residue, or NULL
 * @param[in]   cb      Progress callback, or NULL
 * @param[in]   ctx     The OSSL_FXN_CTX arena
 * @param[in]   libctx  The library context for the random draws
 * @returns             1 on success, 0 on error
 *
 * @note The generation runs in an arena temporary with one limb of headroom
 *       over @p bits, so a sieve carry past @p bits is detected and redrawn
 *       rather than silently truncated.  The number of redraws and the
 *       Miller-Rabin round count branch on public sizes only; the candidate
 *       values themselves are the secret the caller asked for.
 */
int OSSL_FXN_generate_prime(OSSL_FXN *ret, size_t bits, int safe,
    const OSSL_FXN *add, const OSSL_FXN *rem, BN_GENCB *cb,
    OSSL_FXN_CTX *ctx, OSSL_LIB_CTX *libctx);

/**
 * Calculate the arena payload size that OSSL_FXN_generate_prime() needs.
 *
 * @param[in]   ret     The destination, as for
 *                      OSSL_FXN_generate_prime()
 * @param[in]   bits    The desired size of the prime, in bits
 * @param[in]   safe    Nonzero to generate a safe prime
 * @param[in]   add     Optional residue modulus, or NULL
 * @param[in]   rem     Optional residue, or NULL
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * The returned size covers the generation attempts as well as the primality
 * tests they run.  The same size serves a given |bits| and |safe| regardless
 * of the |add| and |rem| values.
 */
size_t OSSL_FXN_generate_prime_ctx_size_from_nums(const OSSL_FXN *ret,
    size_t bits, int safe, const OSSL_FXN *add, const OSSL_FXN *rem);

/**
 * Calculate the arena payload size that OSSL_FXN_generate_prime() needs, from
 * the operand widths alone.
 *
 * @param[in]   ret_dsize  The width of the result, in limbs, or 0 if
 *                         absent
 * @param[in]   bits       The size of the prime, in bits
 * @param[in]   safe       Whether a safe prime is generated
 * @param[in]   add_dsize  The width of the modulus for the residue
 *                         condition, in limbs, or 0 if absent
 * @param[in]   rem_dsize  The width of the residue, in limbs, or 0 if
 *                         absent
 * @returns                The arena payload size, in bytes.
 * @retval      0          on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_generate_prime_ctx_size_from_sizes(size_t ret_dsize, size_t bits,
    int safe, size_t add_dsize, size_t rem_dsize);

/**
 * Generate a pair of X9.31 parameters Xp and Xq for prime generation.
 * On entry, @p nbits is the sum of the bit lengths of both parameters;
 * each must be of the form 512+128s for s = 0, 1, ...
 *
 * @param[out]  Xp      The first parameter
 * @param[out]  Xq      The second parameter
 * @param[in]   nbits   The total bit length (sum of both)
 * @param[in]   ctx     The OSSL_FXN_CTX arena, sized per
 *                      OSSL_FXN_X931_generate_Xpq_ctx_size_from_nums()
 *                      or
 *                      OSSL_FXN_X931_generate_Xpq_ctx_size_from_sizes()
 * @param[in]   libctx  The library context for the random draws
 * @returns             1 on success, 0 on error
 */
int OSSL_FXN_X931_generate_Xpq(OSSL_FXN *Xp, OSSL_FXN *Xq, int nbits,
    OSSL_FXN_CTX *ctx, OSSL_LIB_CTX *libctx);

/**
 * Derive an X9.31 prime @p p from the parameters @p Xp1, @p Xp2 and @p Xp.
 * When @p p1 or @p p2 is NULL, the corresponding intermediate prime is
 * derived in an arena temporary and discarded.  Provided operands must
 * carry the main width (@p Xp's width): @p Xp1, @p Xp2, and any non-NULL
 * @p p1 / @p p2 all do.  @p p itself must carry double that width, to
 * hold the accumulated candidates modulo p1 * p2.
 *
 * @param[out]  p       The derived prime
 * @param[out]  p1      The returned intermediate prime, or NULL
 * @param[out]  p2      The returned intermediate prime, or NULL
 * @param[in]   Xp      The starting parameter
 * @param[in]   Xp1     The first parameter for p1
 * @param[in]   Xp2     The second parameter for p2
 * @param[in]   e       The exponent; must be odd
 * @param[in]   ctx     The OSSL_FXN_CTX arena, sized per
 *                      OSSL_FXN_X931_derive_prime_ctx_size_from_nums() or
 *                      OSSL_FXN_X931_derive_prime_ctx_size_from_sizes()
 * @param[in]   cb      Progress callback, or NULL
 * @param[in]   libctx  The library context for the random draws
 * @returns             1 on success, 0 on error
 *
 * @note The embedded primality tests branch on public sizes and public
 *       round counts only; the candidate values are the secret the caller
 *       asked for.
 */
int OSSL_FXN_X931_derive_prime(OSSL_FXN *p, OSSL_FXN *p1, OSSL_FXN *p2,
    const OSSL_FXN *Xp, const OSSL_FXN *Xp1, const OSSL_FXN *Xp2,
    const OSSL_FXN *e, OSSL_FXN_CTX *ctx, BN_GENCB *cb,
    OSSL_LIB_CTX *libctx);

/**
 * Generate an X9.31 prime @p p using random Xp1 and Xp2 parameters, then
 * defer to OSSL_FXN_X931_derive_prime().  Any non-NULL @p p1, @p p2, @p Xp1
 * and @p Xp2 receive the intermediate values.  All operands except @p p
 * carry @p Xp's width, which must be at least 101 bits wide for the
 * parameter draws; @p p must carry double that width, same as for
 * OSSL_FXN_X931_derive_prime().
 *
 * @param[out]     p       The derived prime
 * @param[out]     p1      The returned intermediate prime, or NULL
 * @param[out]     p2      The second returned intermediate prime, or
 *                         NULL
 * @param[in,out]  Xp1     The first random parameter, or NULL
 * @param[in,out]  Xp2     The second random parameter, or NULL
 * @param[in]      Xp      The starting parameter from
 *                         OSSL_FXN_X931_generate_Xpq()
 * @param[in]      e       The exponent; must be odd
 * @param[in]      ctx     The OSSL_FXN_CTX arena, sized per
 *                         OSSL_FXN_X931_generate_prime_ctx_size_from_nums()
 *                         or
 *                         OSSL_FXN_X931_generate_prime_ctx_size_from_sizes()
 * @param[in]      cb      Progress callback, or NULL
 * @param[in]      libctx  The library context for the random draws
 * @returns                1 on success, 0 on error
 */
int OSSL_FXN_X931_generate_prime(OSSL_FXN *p, OSSL_FXN *p1, OSSL_FXN *p2,
    OSSL_FXN *Xp1, OSSL_FXN *Xp2, const OSSL_FXN *Xp, const OSSL_FXN *e,
    OSSL_FXN_CTX *ctx, BN_GENCB *cb, OSSL_LIB_CTX *libctx);

/**
 * Calculate the arena payload size that OSSL_FXN_X931_generate_Xpq()
 * needs.
 *
 * @param[in]   Xp      The first parameter to generate
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_X931_generate_Xpq_ctx_size_from_nums(const OSSL_FXN *Xp);

/**
 * Calculate the arena payload size that OSSL_FXN_X931_generate_Xpq() needs,
 * from the operand widths alone.
 *
 * @param[in]   Xp_dsize  The width of the destination, in limbs
 * @returns               The arena payload size, in bytes.
 * @retval      0         on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_X931_generate_Xpq_ctx_size_from_sizes(size_t Xp_dsize);

/**
 * Calculate the arena payload size that OSSL_FXN_X931_generate_prime()
 * needs.
 *
 * @param[in]   p       The OSSL_FXN to receive the derived prime
 * @param[in]   p1      The returned intermediate prime, or NULL
 * @param[in]   p2      The second returned intermediate prime, or
 *                      NULL
 * @param[in]   Xp      The starting parameter
 * @param[in]   e       The exponent
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * The returned size covers the operation's own frame for the parameter
 * draws as well as OSSL_FXN_X931_derive_prime()'s needs.
 */
size_t OSSL_FXN_X931_generate_prime_ctx_size_from_nums(const OSSL_FXN *p,
    const OSSL_FXN *p1, const OSSL_FXN *p2, const OSSL_FXN *Xp,
    const OSSL_FXN *e);

/**
 * Calculate the arena payload size that OSSL_FXN_X931_generate_prime() needs,
 * from the operand widths alone.
 *
 * @param[in]   p_dsize   The width of the prime, in limbs
 * @param[in]   p1_dsize  The width of the first auxiliary prime, in
 *                        limbs, or 0 if absent
 * @param[in]   p2_dsize  The width of the second auxiliary prime, in
 *                        limbs, or 0 if absent
 * @param[in]   Xp_dsize  The width of the seed, in limbs
 * @param[in]   e_dsize   The width of the public exponent, in limbs
 * @returns               The arena payload size, in bytes.
 * @retval      0         on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_X931_generate_prime_ctx_size_from_sizes(size_t p_dsize,
    size_t p1_dsize, size_t p2_dsize, size_t Xp_dsize, size_t e_dsize);

/**
 * Calculate the arena payload size that OSSL_FXN_X931_derive_prime() needs.
 *
 * @param[in]   p       The OSSL_FXN to receive the derived prime
 * @param[in]   p1      The returned intermediate prime, or NULL
 * @param[in]   p2      The second returned intermediate prime, or
 *                      NULL
 * @param[in]   Xp      The starting parameter
 * @param[in]   Xp1     The first parameter for p1
 * @param[in]   Xp2     The second parameter for p2
 * @param[in]   e       The exponent
 * @returns             The arena payload size, in bytes.
 * @retval      0       on arithmetic overflow or invalid input.
 *
 * The returned size includes any frame budget needed by
 * OSSL_FXN_X931_derive_prime().
 */
size_t OSSL_FXN_X931_derive_prime_ctx_size_from_nums(const OSSL_FXN *p,
    const OSSL_FXN *p1, const OSSL_FXN *p2, const OSSL_FXN *Xp,
    const OSSL_FXN *Xp1, const OSSL_FXN *Xp2, const OSSL_FXN *e);

/**
 * Calculate the arena payload size that OSSL_FXN_X931_derive_prime() needs,
 * from the operand widths alone.
 *
 * @param[in]   p_dsize    The width of the prime, in limbs
 * @param[in]   p1_dsize   The width of the first auxiliary prime, in
 *                         limbs, or 0 if absent
 * @param[in]   p2_dsize   The width of the second auxiliary prime, in
 *                         limbs, or 0 if absent
 * @param[in]   Xp_dsize   The width of the seed, in limbs
 * @param[in]   Xp1_dsize  The width of the first auxiliary seed, in
 *                         limbs, or 0 if absent
 * @param[in]   Xp2_dsize  The width of the second auxiliary seed, in
 *                         limbs, or 0 if absent
 * @param[in]   e_dsize    The width of the public exponent, in limbs
 * @returns                The arena payload size, in bytes.
 * @retval      0          on arithmetic overflow or invalid input.
 */
size_t OSSL_FXN_X931_derive_prime_ctx_size_from_sizes(size_t p_dsize,
    size_t p1_dsize, size_t p2_dsize, size_t Xp_dsize, size_t Xp1_dsize,
    size_t Xp2_dsize, size_t e_dsize);
#ifdef __cplusplus
}
#endif

#endif
