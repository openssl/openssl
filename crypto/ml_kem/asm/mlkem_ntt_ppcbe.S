/*
 * Copyright 2024-2026 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the Apache License 2.0 (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */
/*
 * Copyright IBM Corp. 2025, 2026
 *
 * ===================================================================================
 * Written by Danny Tsen <dtsen@us.ibm.com>
 * Enablement for PPC Big Endian by Sandeep Umesh <sanumesh@in.ibm.com>
 */

#include "mlkem_ppc_macros_asm_be.inc"

.machine "any"
.csect .text[PR]

#define ZETA_NTT_OFFSET 0

#define V_Z1  28
#define V_Z2  29
#define V_Z3  30
#define V_Z4  31
#define V_ZETA  31

#define SAVE_REGS \
    STDU    1, -336(1); \
    STD     14, 56(1); \
    STD     15, 64(1); \
    STD     16, 72(1); \
    STD     17, 80(1); \
    STD     18, 88(1); \
    li      10, 128; \
    li      11, 144; \
    li      12, 160; \
    li      14, 176; \
    li      15, 192; \
    li      16, 208; \
    stvx    20, 10, 1; \
    stvx    21, 11, 1; \
    stvx    22, 12, 1; \
    stvx    23, 14, 1; \
    stvx    24, 15, 1; \
    stvx    25, 16, 1; \
    li      10, 224; \
    li      11, 240; \
    li      12, 256; \
    li      14, 272; \
    li      15, 288; \
    li      16, 304; \
    stvx    26, 10, 1; \
    stvx    27, 11, 1; \
    stvx    28, 12, 1; \
    stvx    29, 14, 1; \
    stvx    30, 15, 1; \
    stvx    31, 16, 1

#define RESTORE_REGS \
    li      10, 128; \
    li      11, 144; \
    li      12, 160; \
    li      14, 176; \
    li      15, 192; \
    li      16, 208; \
    lvx     20, 10, 1; \
    lvx     21, 11, 1; \
    lvx     22, 12, 1; \
    lvx     23, 14, 1; \
    lvx     24, 15, 1; \
    lvx     25, 16, 1; \
    li      10, 224; \
    li      11, 240; \
    li      12, 256; \
    li      14, 272; \
    li      15, 288; \
    li      16, 304; \
    lvx     26, 10, 1; \
    lvx     27, 11, 1; \
    lvx     28, 12, 1; \
    lvx     29, 14, 1; \
    lvx     30, 15, 1; \
    lvx     31, 16, 1; \
    LD      14, 56(1); \
    LD      15, 64(1); \
    LD      16, 72(1); \
    LD      17, 80(1); \
    LD      18, 88(1); \
    addi    1, 1, 336

/* ===================================================================== */
/*
 * NTT computation for layer 1, 2, 3, 4 and 5.
 */
/* Load 8 vectors with 4x pipeline
 *
 * Assuming input registers and output vectors as follows,
 *   input offsets - curr (0, r11, r15, r17), peer (r10, r12, r16, r18)
 *   output vectors - v20, v21, v22, v23, v24, v25, v26
 */
#define _ntt_scalar_reduce_4x(_zeta1, _zeta2, _zeta3, _zeta4) \
    lxvw4x     46, 10, 5; \
    lxvw4x     47, 12, 5; \
    lxvw4x     48, 16, 5; \
    lxvw4x     49, 18, 5; \
    zeta_scalar_mul(14, _zeta1, 20, 21); \
    zeta_scalar_mul(15, _zeta2, 22, 23); \
    zeta_scalar_mul(16, _zeta3, 24, 25); \
    zeta_scalar_mul(17, _zeta4, 26, 27); \
    Barrett_reduce_delayed(20, 21, 14); \
    Barrett_reduce_delayed(22, 23, 15); \
    Barrett_reduce_delayed(24, 25, 16); \
    Barrett_reduce_delayed(26, 27, 17); \
    reduce_once_4x(14, 15, 16, 17); \
    lxvw4x     42, 0, 5; \
    lxvw4x     43, 11, 5; \
    lxvw4x     44, 15, 5; \
    lxvw4x     45, 17, 5; \
    vsubuhm  0, 10, 14; \
    vadduhm  21, 0, V_kPrime16; \
    vadduhm  20, 14, 10; \
    vsubuhm  0, 11, 15; \
    vadduhm  23, 0, V_kPrime16; \
    vadduhm  22, 15, 11; \
    vsubuhm  0, 12, 16; \
    vadduhm  25, 0, V_kPrime16; \
    vadduhm  24, 16, 12; \
    vsubuhm  0, 13, 17; \
    vadduhm  27, 0, V_kPrime16; \
    vadduhm  26, 17, 13

/* Delayed writes resulting curr and peer coefficients */
#define delayed_writes_curr_peer(_c1, _p1, _c2, _p2, _c3, _p3, _c4, _p4) \
    stxvw4x    VSX(_c1), 0, 5; \
    stxvw4x    VSX(_p1), 10, 5; \
    stxvw4x    VSX(_c2), 11, 5; \
    stxvw4x    VSX(_p2), 12, 5; \
    stxvw4x    VSX(_c3), 15, 5; \
    stxvw4x    VSX(_p3), 16, 5; \
    stxvw4x    VSX(_c4), 17, 5; \
    stxvw4x    VSX(_p4), 18, 5

#define ntt_reduce_delayed_write \
    _ntt_scalar_reduce_4x(V_ZETA, V_ZETA, V_ZETA, V_ZETA); \
    reduce_once_4x(20, 22, 24, 26); \
    reduce_once_4x(21, 23, 25, 27); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27)

/*
 * NTT layer 1, Offset between legs = 128.
 */
#define NTT_Layer1_4x \
    ntt_reduce_delayed_write; \
    addi  5, 5, 64

/*
 * NTT layer 2, Offset between legs = 64.
 */
#define NTT_Layer2_4x \
    ntt_reduce_delayed_write; \
    addi  5, 5, 64

/*
 * NTT layer 3, Offset between legs = 32.
 */
#define NTT_Layer3_4x \
    lvx     V_ZETA, 0, 14; \
    addi  14, 14, 16; \
    ntt_reduce_delayed_write; \
    addi  5, 5, 128

/*
 * NTT layer 4, Offset between legs = 16.
 */
#define NTT_Layer4_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    _ntt_scalar_reduce_4x(V_Z1, V_Z1, V_Z2, V_Z2); \
    reduce_once_4x(20, 22, 24, 26); \
    reduce_once_4x(21, 23, 25, 27); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27); \
    addi  5, 5, 128

/*
 * NTT layer 5, Offset between legs = 8.
 */
#define NTT_Layer5_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z3, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z4, 0, 14; \
    addi  14, 14, 16; \
    _ntt_scalar_reduce_4x(V_Z1, V_Z2, V_Z3, V_Z4); \
    reduce_once_4x(20, 22, 24, 26); \
    reduce_once_4x(21, 23, 25, 27); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27); \
    addi  5, 5, 128

/* ===================================================================== */
/* Layer 6 layout -
 *  each load contains 4 curr and 4 peer elements
 *  xxpermidi -> 8 curr elements and 8 peer elements
 */

#define _load_transpose_layer6 \
    lxvw4x     4, 0, 5; \
    lxvw4x     5, 10, 5; \
    lxvw4x     6, 11, 5; \
    lxvw4x     7, 12, 5; \
    lxvw4x     8, 15, 5; \
    lxvw4x     9, 16, 5; \
    lxvw4x    10, 17, 5; \
    lxvw4x    11, 18, 5; \
    xxpermdi  46, 4, 5, 3; \
    xxpermdi   0, 4, 5, 0; \
    xxpermdi  47, 6, 7, 3; \
    xxpermdi   1, 6, 7, 0; \
    xxpermdi  48, 8, 9, 3; \
    xxpermdi   2, 8, 9, 0; \
    xxpermdi  49, 10, 11, 3; \
    xxpermdi   3, 10, 11, 0

/*
 * _layer_reduce_4x- common code for layer 6 and 7
 *
 * Assuming input registers and output vectors as follows,
 *   input offsets - curr (0, r11, r15, r17), peer (r10, r12, r16, r18)
 *   output vectors - v20, v21, v22, v23, v24, v25, v26
 */
#define _layer_reduce_4x \
    zeta_scalar_mul(14, V_Z1, 20, 21); \
    zeta_scalar_mul(15, V_Z2, 22, 23); \
    zeta_scalar_mul(16, V_Z3, 24, 25); \
    zeta_scalar_mul(17, V_Z4, 26, 27); \
    Barrett_reduce_delayed(20, 21, 14); \
    Barrett_reduce_delayed(22, 23, 15); \
    Barrett_reduce_delayed(24, 25, 16); \
    Barrett_reduce_delayed(26, 27, 17); \
    reduce_once_4x(14, 15, 16, 17); \
    xxlor     42, 0, 0; \
    xxlor     43, 1, 1; \
    xxlor     44, 2, 2; \
    xxlor     45, 3, 3; \
    vsubuhm  0, 10, 14; \
    vadduhm  21, 0, V_kPrime16; \
    vadduhm  20, 14, 10; \
    vsubuhm  0, 11, 15; \
    vadduhm  23, 0, V_kPrime16; \
    vadduhm  22, 15, 11; \
    vsubuhm  0, 12, 16; \
    vadduhm  25, 0, V_kPrime16; \
    vadduhm  24, 16, 12; \
    vsubuhm  0, 13, 17; \
    vadduhm  27, 0, V_kPrime16; \
    vadduhm  26, 17, 13

#define _ntt_layer6_reduce_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z3, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z4, 0, 14; \
    addi  14, 14, 16; \
    _load_transpose_layer6; \
    _layer_reduce_4x

/*
 * NTT layer 6,  Offset between legs = 4.
 */

#define NTT_Layer6_4x \
    _ntt_layer6_reduce_4x; \
    reduce_once_4x(20, 22, 24, 26); \
    reduce_once_4x(21, 23, 25, 27); \
    xxpermdi 38, 52, 53, 0; \
    xxpermdi 39, 52, 53, 3; \
    xxpermdi 40, 54, 55, 0; \
    xxpermdi 41, 54, 55, 3; \
    xxpermdi 42, 56, 57, 0; \
    xxpermdi 43, 56, 57, 3; \
    xxpermdi 44, 58, 59, 0; \
    xxpermdi 45, 58, 59, 3; \
    delayed_writes_curr_peer(6, 7, 8, 9, 10, 11, 12, 13); \
    addi 5, 5, 128

/* Layer 7 layout -
 *  each load contains 2 curr and 2 peer elements.
 *    -> curr1 curr1 peer1 peer1 curr2 curr2 peer2 peer2
 *  vmrgew and vmrgow -> 8 curr elements and 8 peer elements
 */


#define _load_transpose_layer7 \
    lxvw4x 32, 0, 5; \
    lxvw4x 38, 10, 5; \
    lxvw4x 39, 11, 5; \
    lxvw4x 40, 12, 5; \
    lxvw4x 41, 15, 5; \
    lxvw4x 42, 16, 5; \
    lxvw4x 43, 17, 5; \
    lxvw4x 44, 18, 5; \
    vmrgow 14, 0, 6; \
    vmrgew 0, 0, 6; \
    vmrgow 15, 7, 8; \
    vmrgew 6, 7, 8; \
    vmrgow 16, 9, 10; \
    vmrgew 8, 9, 10; \
    vmrgow 17, 11, 12; \
    vmrgew 13, 11, 12; \
    xxlor 0, 32, 32; \
    xxlor 1, 38, 38; \
    xxlor 2, 40, 40; \
    xxlor 3, 45, 45

#define _ntt_layer7_reduce_4x \
    lvx V_Z1, 0, 14; \
    addi 14, 14, 16; \
    lvx V_Z2, 0, 14; \
    addi 14, 14, 16; \
    lvx V_Z3, 0, 14; \
    addi 14, 14, 16; \
    lvx V_Z4, 0, 14; \
    addi 14, 14, 16; \
    _load_transpose_layer7; \
    _layer_reduce_4x

#define NTT_Layer7_4x \
    _ntt_layer7_reduce_4x; \
    reduce_once_4x(20, 22, 24, 26); \
    reduce_once_4x(21, 23, 25, 27); \
    vmrgew 6, 20, 21; \
    vmrgow 7, 20, 21; \
    vmrgew 8, 22, 23; \
    vmrgow 9, 22, 23; \
    vmrgew 10, 24, 25; \
    vmrgow 11, 24, 25; \
    vmrgew 12, 26, 27; \
    vmrgow 13, 26, 27; \
    delayed_writes_curr_peer(6, 7, 8, 9, 10, 11, 12, 13); \
    addi 5, 5, 128

#define Load_consts \
    LD 10, .Lmlkem_ntt_ppcbe_constptr(2); \
    lvx V_kPrime16, 0, 10; \
    li  7, 16; \
    lvx V_kPrime32, 7, 10; \
    li  7, 32; \
    lvx V_kBarrettMultiplier, 7, 10; \
    li  7, 48; \
    lvx V_kBarrettShift, 7, 10; \
    li  7, 64; \
    lvx V_kInverseDegree, 7, 10

/* ===================================================================== */
/*
 * mlkem_ntt_ppcbe(int16_t *r)
 *   Compute forward NTT based on the following 7 layers -
 *     len = 128, 64, 32, 16, 8, 4, 2.
 *
 *   Each layer compute the coefficients on 2 legs, start and start + len*2 offsets.
 *
 *   leg 1                        leg 2
 *   -----                        -----
 *   start                        start+len*2
 *   start+next                   start+len*2+next
 *   start+next+next              start+len*2+next+next
 *   start+next+next+next         start+len*2+next+next+next
 *
 *   The resulting coefficients then store back to each leg's offset.
 *
 *   Each vector has the same corresponding zeta except len=4 and len=2.
 *
 *   len=4 has 4-4 layout which means every 4 16-bit coefficients has the same zeta.
 *   and len=2 has 2-2-2-2 layout which means every 2 16-bit coefficients has the same zeta.
 *   e.g.
 *         coeff vector    a1   a2   a3  a4  a5  a6  a7  a8
 *         zeta  vector    z1   z1   z2  z2  z3  z3  z4  z4
 *
 *   For len=4 and len=2, each vector will get permuted to leg1 and leg2. Zeta is
 *   pre-arranged for the leg1 and leg2.  After the computation, each vector needs
 *   to transpose back to its original 4-4 or 2-2-2-2 layout.
 *
 */

.align 4
.globl .mlkem_ntt_ppcbe
.globl mlkem_ntt_ppcbe
.csect mlkem_ntt_ppcbe[DS]
mlkem_ntt_ppcbe:
        ADDR_WORD .mlkem_ntt_ppcbe, TOC[TC0], 0
.csect .text[PR]
.align 4
.mlkem_ntt_ppcbe:
        SAVE_REGS

        Load_consts
        LD 8, .Lmlkem_ntt_ppcbe_constptr(2)
        addi 8, 8, 80
        addi    14, 8, ZETA_NTT_OFFSET

.align 4
        /*
         * Layer 1. len = 128
         */
        mr      5, 3
        li      10, 256        /* offset to next peer */
        li      11, 16
        li      12, 256+16
        li      15, 32
        li      16, 256+32
        li      17, 48
        li      18, 256+48

        lvx     V_ZETA, 0, 14
        addi  14, 14, 16
        NTT_Layer1_4x
        NTT_Layer1_4x
        NTT_Layer1_4x
        NTT_Layer1_4x

.align 4
        /*
         * Layer 2. len = 64
         */
        mr      5, 3
        li      10, 128        /* offset to next peer */
        li      11, 16
        li      12, 128+16
        li      15, 32
        li      16, 128+32
        li      17, 48
        li      18, 128+48

        lvx     V_ZETA, 0, 14
        addi  14, 14, 16
        NTT_Layer2_4x
        NTT_Layer2_4x
        addi  5, 5, 128
        lvx     V_ZETA, 0, 14
        addi  14, 14, 16
        NTT_Layer2_4x
        NTT_Layer2_4x
        addi  5, 5, 128

.align 4
        /*
         * Layer 3. len = 32
         */
        mr      5, 3
        li      10, 64        /* offset to next peer */
        li      11, 16
        li      12, 64+16
        li      15, 32
        li      16, 64+32
        li      17, 48
        li      18, 64+48

        NTT_Layer3_4x
        NTT_Layer3_4x
        NTT_Layer3_4x
        NTT_Layer3_4x

.align 4
        /*
         * Layer 4. len = 16
         */
        mr      5, 3
        li      10, 32        /* offset to next peer */
        li      11, 16
        li      12, 48
        li      15, 64
        li      16, 64+32
        li      17, 64+16
        li      18, 96+16

        NTT_Layer4_4x
        NTT_Layer4_4x
        NTT_Layer4_4x
        NTT_Layer4_4x

.align 4
        /*
         * Layer 5. len = 8
         */
        mr      5, 3
        li      10, 16        /* offset to next peer */
        li      11, 32
        li      12, 48
        li      15, 64
        li      16, 80
        li      17, 96
        li      18, 112

        NTT_Layer5_4x
        NTT_Layer5_4x
        NTT_Layer5_4x
        NTT_Layer5_4x

.align 4
        /*
         * Layer 6. len = 4
         *    Load zeta vectors in 4-4 layout
         */
        mr      5, 3

        NTT_Layer6_4x
        NTT_Layer6_4x
        NTT_Layer6_4x
        NTT_Layer6_4x

.align 4
        /*
         * Layer 7. len = 2
         *    Load zeta vectors in 2-2-2-2 layout
         */
        mr      5, 3
        li      10, 16

        NTT_Layer7_4x
        NTT_Layer7_4x
        NTT_Layer7_4x
        NTT_Layer7_4x

        RESTORE_REGS
        blr


.toc
.Lmlkem_ntt_ppcbe_constptr:
        .tc .mlkem_ntt_ppcbe_constants[TC],.mlkem_ntt_ppcbe_constants[RO]
.csect .mlkem_ntt_ppcbe_constants[RO], 4
.align 4
.mlkem_ntt_ppcbe_consts:
.short kPrime, kPrime, kPrime, kPrime, kPrime, kPrime, kPrime, kPrime
.long  kPrime, kPrime, kPrime, kPrime
.long  kBarrettMultiplier, kBarrettMultiplier, kBarrettMultiplier, kBarrettMultiplier
.llong kBarrettShift, kBarrettShift
.short kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree , kInverseDegree

/* zetas */
mlkem_ntt_zetas:
/* For ntt len = 128, 64, 32, 16, 8 */
.short  1729, 1729, 1729, 1729, 1729, 1729, 1729, 1729
.short  2580, 2580, 2580, 2580, 2580, 2580, 2580, 2580
.short  3289, 3289, 3289, 3289, 3289, 3289, 3289, 3289
.short  2642, 2642, 2642, 2642, 2642, 2642, 2642, 2642
.short  630, 630, 630, 630, 630, 630, 630, 630
.short  1897, 1897, 1897, 1897, 1897, 1897, 1897, 1897
.short  848, 848, 848, 848, 848, 848, 848, 848
.short  1062, 1062, 1062, 1062, 1062, 1062, 1062, 1062
.short  1919, 1919, 1919, 1919, 1919, 1919, 1919, 1919
.short  193, 193, 193, 193, 193, 193, 193, 193
.short  797, 797, 797, 797, 797, 797, 797, 797
.short  2786, 2786, 2786, 2786, 2786, 2786, 2786, 2786
.short  3260, 3260, 3260, 3260, 3260, 3260, 3260, 3260
.short  569, 569, 569, 569, 569, 569, 569, 569
.short  1746, 1746, 1746, 1746, 1746, 1746, 1746, 1746
.short  296, 296, 296, 296, 296, 296, 296, 296
.short  2447, 2447, 2447, 2447, 2447, 2447, 2447, 2447
.short  1339, 1339, 1339, 1339, 1339, 1339, 1339, 1339
.short  1476, 1476, 1476, 1476, 1476, 1476, 1476, 1476
.short  3046, 3046, 3046, 3046, 3046, 3046, 3046, 3046
.short  56, 56, 56, 56, 56, 56, 56, 56
.short  2240, 2240, 2240, 2240, 2240, 2240, 2240, 2240
.short  1333, 1333, 1333, 1333, 1333, 1333, 1333, 1333
.short  1426, 1426, 1426, 1426, 1426, 1426, 1426, 1426
.short  2094, 2094, 2094, 2094, 2094, 2094, 2094, 2094
.short  535, 535, 535, 535, 535, 535, 535, 535
.short  2882, 2882, 2882, 2882, 2882, 2882, 2882, 2882
.short  2393, 2393, 2393, 2393, 2393, 2393, 2393, 2393
.short  2879, 2879, 2879, 2879, 2879, 2879, 2879, 2879
.short  1974, 1974, 1974, 1974, 1974, 1974, 1974, 1974
.short  821, 821, 821, 821, 821, 821, 821, 821
/* For ntt len = 4 */
.short  289, 289, 289, 289, 331, 331, 331, 331
.short  3253, 3253, 3253, 3253, 1756, 1756, 1756, 1756
.short  1197, 1197, 1197, 1197, 2304, 2304, 2304, 2304
.short  2277, 2277, 2277, 2277, 2055, 2055, 2055, 2055
.short  650, 650, 650, 650, 1977, 1977, 1977, 1977
.short  2513, 2513, 2513, 2513, 632, 632, 632, 632
.short  2865, 2865, 2865, 2865, 33, 33, 33, 33
.short  1320, 1320, 1320, 1320, 1915, 1915, 1915, 1915
.short  2319, 2319, 2319, 2319, 1435, 1435, 1435, 1435
.short  807, 807, 807, 807, 452, 452, 452, 452
.short  1438, 1438, 1438, 1438, 2868, 2868, 2868, 2868
.short  1534, 1534, 1534, 1534, 2402, 2402, 2402, 2402
.short  2647, 2647, 2647, 2647, 2617, 2617, 2617, 2617
.short  1481, 1481, 1481, 1481, 648, 648, 648, 648
.short  2474, 2474, 2474, 2474, 3110, 3110, 3110, 3110
.short  1227, 1227, 1227, 1227, 910, 910, 910, 910
/* Layer 7: BE word-interleaved zetas (z1, z3, z2, z4). */
.short 17, 17, 583, 583, 2761, 2761, 2649, 2649
.short 1637, 1637, 2288, 2288, 723, 723, 1100, 1100
.short 1409, 1409, 3281, 3281, 2662, 2662, 233, 233
.short 756, 756, 3015, 3015, 2156, 2156, 3050, 3050
.short 1703, 1703, 2789, 2789, 1651, 1651, 1789, 1789
.short 1847, 1847, 1461, 1461, 952, 952, 2687, 2687
.short 939, 939, 2437, 2437, 2308, 2308, 2388, 2388
.short 733, 733, 268, 268, 2337, 2337, 641, 641
.short 1584, 1584, 2037, 2037, 2298, 2298, 3220, 3220
.short 375, 375, 2090, 2090, 2549, 2549, 1645, 1645
.short 1063, 1063, 2773, 2773, 319, 319, 757, 757
.short 2099, 2099, 2466, 2466, 561, 561, 2594, 2594
.short 2804, 2804, 403, 403, 1092, 1092, 1026, 1026
.short 1143, 1143, 2775, 2775, 2150, 2150, 886, 886
.short 1722, 1722, 1874, 1874, 1212, 1212, 1029, 1029
.short 2110, 2110, 885, 885, 2935, 2935, 2154, 2154
