/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#ifndef OPENSSL_AARCH64_DIT_H
#define OPENSSL_AARCH64_DIT_H
#pragma once

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Data-independent timing.
 *
 * OSSL_ENABLE_DIT_FOR_SCOPE must be placed before code that uses instructions
 * whose timing depends on their data - otherwise constant-time code might not
 * be.
 *
 * OSSL_ENABLE_DIT_FOR_SCOPE can be placed at the beginning of a code section
 * that makes repeated calls to crypto functions.
 *
 * DIT state will automatically be restored to its previous value at the end of
 * the scope.
 *
 * This can reduce the overhead of repeatedly setting and resetting the state.
 *
 * Note that this requires the cleanup attribute to function, and that this
 * attribute is not supported in clang versions before 15. Support for the
 * cleanup attribute was introduced into GCC in version 4.0, which pre-dates
 * AArch64. Currently only these two compilers are supported; other compilers
 * can be added to the list below provided they support
 * __attribute__((cleanup())).
 */

#if defined(OPENSSL_NO_ASM)
#ifdef OSSL_DIT
#undef OSSL_DIT
#endif
#else
#if defined(__aarch64__) && defined(OSSL_DIT)
#if !defined(__GNUC__) || (defined(__clang__) && __clang_major__ < 15)
#warning "Unsupported compiler - disabling DIT"
#undef OSSL_DIT
#endif /* !defined(__GNUC__) || (defined(__clang__) && __clang_major__ < 15) */
#endif /* defined(__aarch64__) && defined(OSSL_DIT) */
#endif /* OPENSSL_NO_ASM */

#if defined(__aarch64__) && defined(OSSL_DIT)

/* Internal functions used by OSSL_ENABLE_DIT_FOR_SCOPE */

/**
 * @brief                   If ossl_ensure_dit_on() changed the DIT state to turn it on, restore DIT
 *                          state to off.
 *
 * @note                    This function is designed only to be used as part of the macro
 *                          OSSL_ENABLE_DIT_FOR_SCOPE in conjunction with ossl_ensure_dit_on().
 *
 * @param dit_changed       Value to indicate if ossl_ensure_dit_on() changed the DIT state to turn
 *                          it on: Non-zero if it did, zero if no change occurred.
 */
void ossl_restore_original_dit(volatile int *dit_changed);

/**
 * @brief                   If DIT is supported but currently off, this function sets DIT on and
 *                          returns the value specified to indicate that DIT state changed. We allow
 *                          the caller to supply the "changed" value returned so that bit flags can
 *                          be supported more easily.
 *
 * @note                    This function is designed only to be used as part of the macro
 *                          OSSL_ENABLE_DIT_FOR_SCOPE in conjunction with
 *                          ossl_restore_original_dit().
 *
 * @param value_if_changed  Value to be returned if DIT state changes as a result of calling this
 *                          function.
 *
 * @return                  Whether or not DIT state changed: 0 for no change, value given if
 *                          DIT state changed.
 */
int ossl_ensure_dit_on(int);

/**
 * @brief                   Macro to ensure DIT is on for a scope if DIT is enabled.
 *
 * @note                    It is possible for CPU feature detection to occur inside the scope
 *                          defined here (between ossl_ensure_dit_on() and
 *                          ossl_restore_original_dit(), so ossl_restore_original_dit should only
 *                          change the DIT state back if it was actually changed by
 *                          ossl_ensure_dit_on() in the first place.
 */
#define OSSL_ENABLE_DIT_FOR_SCOPE                           \
    volatile int dit_changed_                               \
        __attribute__((cleanup(ossl_restore_original_dit))) \
        __attribute__((unused))                             \
        = ossl_ensure_dit_on(1);

/**
 * @brief                   Get the current DIT state. We allow the caller to supply the "on" value
 *                          returned so that bit flags can be supported more easily.
 *
 * @param value_for_on      Value to be returned if DIT is on.
 *
 * @return                  DIT state: 0 for off, value given for on.
 */
int ossl_get_dit(int value_for_on);

/**
 * @brief                   Ensure DIT is on (if dit_val is non-zero) or off, and return the
 *                          previous DIT state so that we can restore it later. We allow the caller
 *                          to supply the "on" value returned so that bit flags can be supported
 *                          more easily.
 *
 * @param dit_val           Value to set for DIT - zero for off, non-zero for on.
 *
 * @param value_for_on      Value to be returned if DIT was on prior to calling this function.
 *
 * @return                  Previous DIT state: 0 for off, value given for on.
 */
int ossl_set_dit(const int dit_val, const int value_for_on);

#else

#define OSSL_ENABLE_DIT_FOR_SCOPE

#endif /* __aarch64__ && OSSL_DIT */

#ifdef __cplusplus
}
#endif
#endif
