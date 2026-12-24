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
 *
 * Enablement for PPC Big Endian by Sandeep Umesh <sanumesh@in.ibm.com>
 */

#include "mlkem_ppc_macros_asm_be.inc"

.machine "any"
.csect .text[PR]

#define ZETA_INTT_OFFSET 0

#define PEER  17
#define CURR  18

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

/*
 * _intt_layer_reduce_4x- common code for layer 6 and 7
 *
 * Assuming input registers and output vectors as follows,
 *   input offsets - curr (0, r11, r15, r17), peer (r10, r12, r16, r18)
 *   output vectors - v20, v21, v22, v23, v24, v25, v26
 */
#define _intt_layer_reduce_4x \
    vsubuhm  0, 10, 14; \
    vadduhm  20, 14, 10; \
    vadduhm  21, 0, V_kPrime16; \
    vsubuhm  0, 11, 15; \
    vadduhm  22, 15, 11; \
    vadduhm  23, 0, V_kPrime16; \
    vsubuhm  0, 12, 16; \
    vadduhm  24, 16, 12; \
    vadduhm  25, 0, V_kPrime16; \
    vsubuhm  0, 13, 17; \
    vadduhm  26, 17, 13; \
    vadduhm  27, 0, V_kPrime16; \
    zeta_scalar_mul(21, V_Z1, 8, 9); \
    zeta_scalar_mul(23, V_Z2, 18, 19); \
    Barrett_reduce_delayed_2x(8, 9, 18, 19, 21, 23); \
    zeta_scalar_mul(25, V_Z3, 8, 9); \
    zeta_scalar_mul(27, V_Z4, 18, 19); \
    Barrett_reduce_delayed_2x(8, 9, 18, 19, 25, 27); \
    reduce_once_4x(21, 23, 25, 27)

/* Layer 1 layout -
 *  each load contains 2 curr and 2 peer elements.
 *    -> curr1 curr1 peer1 peer1 curr2 curr2 peer2 peer2
 *  vmrgew and vmrgow -> 8 curr elements and 8 peer elements
 */
/*
 * INTT layer 1,  Offset between legs = 2.
 */


#define _load_transpose_layer1 \
    lxvw4x     32, 0, 5; \
    lxvw4x     38, 10, 5; \
    lxvw4x     39, 11, 5; \
    lxvw4x     40, 12, 5; \
    lxvw4x     41, 15, 5; \
    lxvw4x     42, 16, 5; \
    lxvw4x     43, 17, 5; \
    lxvw4x     44, 18, 5; \
    vmrgow 14, 0, 6; \
    vmrgow 15, 7, 8; \
    vmrgow 16, 9, 10; \
    vmrgow 17, 11, 12; \
    vmrgew 13, 11, 12; \
    vmrgew 12, 9, 10; \
    vmrgew 11, 7, 8; \
    vmrgew 10, 0, 6


#define _intt_layer1_reduce_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z3, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z4, 0, 14; \
    addi  14, 14, 16; \
    _load_transpose_layer1; \
    _intt_layer_reduce_4x


#define INTT_Layer1_4x \
    _intt_layer1_reduce_4x; \
    reduce_once_4x(20, 22, 24, 26); \
    vmrgew   6, 20, 21; \
    vmrgow   7, 20, 21; \
    vmrgew   8, 22, 23; \
    vmrgow   9, 22, 23; \
    vmrgew  10, 24, 25; \
    vmrgow  11, 24, 25; \
    vmrgew  12, 26, 27; \
    vmrgow  13, 26, 27; \
    delayed_writes_curr_peer(6, 7, 8, 9, 10, 11, 12, 13); \
    addi  5, 5, 128


/* Layer 2 layout -
 *  each load contains 4 curr and 4 peer elements
 *  xxpermidi -> 8 curr elements and 8 peer elements
 */
/*
 * INTT layer 2,  Offset between legs = 4.
 */
#define _load_transpose_layer2 \
    lxvw4x     4, 0, 5; \
    lxvw4x     5, 10, 5; \
    lxvw4x     6, 11, 5; \
    lxvw4x     7, 12, 5; \
    lxvw4x     8, 15, 5; \
    lxvw4x     9, 16, 5; \
    lxvw4x     10, 17, 5; \
    lxvw4x     11, 18, 5; \
    xxpermdi 46, 5, 4, 3; \
    xxpermdi 42, 5, 4, 0; \
    xxpermdi 47, 7, 6, 3; \
    xxpermdi 43, 7, 6, 0; \
    xxpermdi 48, 9, 8, 3; \
    xxpermdi 44, 9, 8, 0; \
    xxpermdi 49, 11, 10, 3; \
    xxpermdi 45, 11, 10, 0

#define _intt_layer2_reduce_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z3, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z4, 0, 14; \
    addi  14, 14, 16; \
    _load_transpose_layer2; \
    _intt_layer_reduce_4x

#define INTT_Layer2_4x \
    _intt_layer2_reduce_4x; \
    reduce_once_4x(20, 22, 24, 26); \
    xxpermdi 38, 52, 53, 3; \
    xxpermdi 39, 52, 53, 0; \
    xxpermdi 40, 54, 55, 3; \
    xxpermdi 41, 54, 55, 0; \
    xxpermdi 42, 56, 57, 3; \
    xxpermdi 43, 56, 57, 0; \
    xxpermdi 44, 58, 59, 3; \
    xxpermdi 45, 58, 59, 0; \
    delayed_writes_curr_peer(6, 7, 8, 9, 10, 11, 12, 13); \
    addi  5, 5, 128

/* ===================================================================== */
/*
 * INTT computation for layer 3, 4, 5, 6 and 7.
 */

/* Load 8 vectors with 4x pipeline
 *
 * Assuming input registers and output vectors as follows,
 *   input offsets - curr (0, r11, r15, r17), peer (r10, r12, r16, r18)
 *   output vectors - v20, v21, v22, v23, v24, v25, v26
 */
#define _intt_scalar_reduce_4x(_zeta1, _zeta2, _zeta3, _zeta4) \
    lxvw4x     46, 10, 5; \
    lxvw4x     47, 12, 5; \
    lxvw4x     48, 16, 5; \
    lxvw4x     49, 18, 5; \
    lxvw4x     42, 0, 5; \
    lxvw4x     43, 11, 5; \
    lxvw4x     44, 15, 5; \
    lxvw4x     45, 17, 5; \
    vsubuhm  0, 10, 14; \
    vadduhm  20, 14, 10; \
    vadduhm  21, 0, V_kPrime16; \
    vsubuhm  0, 11, 15; \
    vadduhm  22, 15, 11; \
    vadduhm  23, 0, V_kPrime16; \
    vsubuhm  0, 12, 16; \
    vadduhm  24, 16, 12; \
    vadduhm  25, 0, V_kPrime16; \
    vsubuhm  0, 13, 17; \
    vadduhm  26, 17, 13; \
    vadduhm  27, 0, V_kPrime16; \
    zeta_scalar_mul(21, _zeta1, 8, 9); \
    zeta_scalar_mul(23, _zeta2, 18, 19); \
    Barrett_reduce_delayed_2x(8, 9, 18, 19, 21, 23); \
    zeta_scalar_mul(25, _zeta3, 8, 9); \
    zeta_scalar_mul(27, _zeta4, 18, 19); \
    Barrett_reduce_delayed_2x(8, 9, 18, 19, 25, 27); \
    reduce_once_4x(21, 23, 25, 27)

/*
 * INTT layer 3, Offset between legs = 8.
 */
#define INTT_Layer3_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z3, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z4, 0, 14; \
    addi  14, 14, 16; \
    _intt_scalar_reduce_4x(V_Z1, V_Z2, V_Z3, V_Z4); \
    reduce_once_4x(20, 22, 24, 26); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27); \
    addi  5, 5, 128

/*
 * INTT layer 4, Offset between legs = 16.
 */
#define INTT_Layer4_4x \
    lvx     V_Z1, 0, 14; \
    addi  14, 14, 16; \
    lvx     V_Z2, 0, 14; \
    addi  14, 14, 16; \
    _intt_scalar_reduce_4x(V_Z1, V_Z1, V_Z2, V_Z2); \
    reduce_once_4x(20, 22, 24, 26); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27); \
    addi  5, 5, 128

#define intt_reduce_delayed_write \
    _intt_scalar_reduce_4x(V_ZETA, V_ZETA, V_ZETA, V_ZETA); \
    reduce_once_4x(20, 22, 24, 26); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27)

/*
 * INTT layer 5, Offset between legs = 32.
 */
#define INTT_Layer5_4x \
    lvx     V_ZETA, 0, 14; \
    addi  14, 14, 16; \
    intt_reduce_delayed_write; \
    addi  5, 5, 128

/*
 * INTT layer 6, Offset between legs = 64.
 */
#define INTT_Layer6_4x \
    intt_reduce_delayed_write; \
    addi  5, 5, 64

/*
 * INTT layer 7, Offset between legs = 128.
 */
#define INTT_Layer7_4x \
    intt_reduce_delayed_write; \
    addi  5, 5, 64

/* ===================================================================== */
/* Multiply a scalar by a constant (kInverseDegree=3303). */
#define _mul_const_reduce_2x(_x1, _x2) \
    vmulouh  6, _x1, V_kInverseDegree; \
    vmuleuh  7, _x1, V_kInverseDegree; \
    xxmrglw  60, 39, 38; \
    xxmrghw  61, 39, 38; \
    vmulouh  6, _x2, V_kInverseDegree; \
    vmuleuh  7, _x2, V_kInverseDegree; \
    xxmrglw  62, 39, 38; \
    xxmrghw  63, 39, 38; \
    Barrett_reduce_delayed_2x(28, 29, 30, 31, _x1, _x2)

#define scalar_mul_const_8x \
    lxvw4x     52, 0, 5; \
    lxvw4x     53, 10, 5; \
    lxvw4x     54, 11, 5; \
    lxvw4x     55, 12, 5; \
    lxvw4x     56, 15, 5; \
    lxvw4x     57, 16, 5; \
    lxvw4x     58, 17, 5; \
    lxvw4x     59, 18, 5; \
    _mul_const_reduce_2x(20, 21); \
    _mul_const_reduce_2x(22, 23); \
    _mul_const_reduce_2x(24, 25); \
    _mul_const_reduce_2x(26, 27); \
    reduce_once_4x(20, 21, 22, 23); \
    reduce_once_4x(24, 25, 26, 27); \
    delayed_writes_curr_peer(20, 21, 22, 23, 24, 25, 26, 27); \
    addi  5, 5, 128

#define Load_consts \
    LD 10, .Lmlkem_inverse_ntt_ppcbe_constptr(2); \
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
 * mlkem_inverse_ntt_ppcbe(int16_t *r)
 *   Compute inverse NTT based on the following 7 layers -
 *     len = 2, 4, 8, 16, 32, 64, 128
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
 *   len=4 has 4-4 layout which means every 4 16-bit coefficients have the same zeta.
 *   and len=2 has 2-2-2-2 layout which means every 2 16-bit coefficients have the same zeta.
 *   e.g.
 *         coeff vector    a1   a2   a3  a4  a5  a6  a7  a8
 *         zeta  vector    z1   z1   z2  z2  z3  z3  z4  z4
 *
 *   For len=4 and len=2, each vector will get permuted to leg1 and leg2. Zeta is
 *   pre-arranged for the leg1 and leg2.  After the computation, each vector needs
 *   to transpose back to its original 4-4 or 2-2-2-2 layout.
 */

.align 4
.globl .mlkem_inverse_ntt_ppcbe
.globl mlkem_inverse_ntt_ppcbe
.csect mlkem_inverse_ntt_ppcbe[DS]
mlkem_inverse_ntt_ppcbe:
        ADDR_WORD .mlkem_inverse_ntt_ppcbe, TOC[TC0], 0
.csect .text[PR]
.align 4
.mlkem_inverse_ntt_ppcbe:

        SAVE_REGS

        Load_consts
        LD 8, .Lmlkem_inverse_ntt_ppcbe_constptr(2)
        addi 8, 8, 80
        addi    14, 8, ZETA_INTT_OFFSET

        li      10, 16        /* offset to next peer */
        li      11, 32
        li      12, 48
        li      15, 64
        li      16, 80
        li      17, 96
        li      18, 112

.align 4
        /*
         * Layer 1. len = 2
         *    Load zeta vectors in 2-2-2-2 layout
         */
        mr      5, 3

        INTT_Layer1_4x
        INTT_Layer1_4x
        INTT_Layer1_4x
        INTT_Layer1_4x

.align 4
        /*
         * Layer 2. len = 4
         *    Load zeta vectors in 4-4 layout
         */
        mr      5, 3

        INTT_Layer2_4x
        INTT_Layer2_4x
        INTT_Layer2_4x
        INTT_Layer2_4x

.align 4
        /*
         * Layer 3. len = 8
         */
        mr      5, 3

        INTT_Layer3_4x
        INTT_Layer3_4x
        INTT_Layer3_4x
        INTT_Layer3_4x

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

        INTT_Layer4_4x
        INTT_Layer4_4x
        INTT_Layer4_4x
        INTT_Layer4_4x

.align 4
        /*
         * Layer 5. len = 32
         */
        mr      5, 3
        li      10, 64        /* offset to next peer */
        li      11, 16
        li      12, 64+16
        li      15, 32
        li      16, 64+32
        li      17, 48
        li      18, 64+48

        INTT_Layer5_4x
        INTT_Layer5_4x
        INTT_Layer5_4x
        INTT_Layer5_4x

.align 4
        /*
         * Layer 6. len = 64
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
        INTT_Layer6_4x
        INTT_Layer6_4x
        addi  5, 5, 128
        lvx     V_ZETA, 0, 14
        addi  14, 14, 16
        INTT_Layer6_4x
        INTT_Layer6_4x
        addi  5, 5, 128

.align 4
        /*
         * Layer 7. len = 128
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
        INTT_Layer7_4x
        INTT_Layer7_4x
        INTT_Layer7_4x
        INTT_Layer7_4x

        /* Multiply a scalar by a constant. */
        mr      5, 3
        li      10, 16
        li      11, 32
        li      12, 48
        li      15, 64
        li      16, 80
        li      17, 96
        li      18, 112

        scalar_mul_const_8x
        scalar_mul_const_8x
        scalar_mul_const_8x
        scalar_mul_const_8x

        RESTORE_REGS
        blr


.toc
.Lmlkem_inverse_ntt_ppcbe_constptr:
        .tc .mlkem_inverse_ntt_ppcbe_constants[TC],.mlkem_inverse_ntt_ppcbe_constants[RO]
.csect .mlkem_inverse_ntt_ppcbe_constants[RO], 4
.align 4
.mlkem_inverse_ntt_ppcbe_consts:
.short kPrime, kPrime, kPrime, kPrime, kPrime, kPrime, kPrime, kPrime
.long  kPrime, kPrime, kPrime, kPrime
.long  kBarrettMultiplier, kBarrettMultiplier, kBarrettMultiplier, kBarrettMultiplier
.llong kBarrettShift, kBarrettShift
.short kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree, kInverseDegree

mlkem_intt_zetas:
/*
 * For intt Len=2
 * reorder zeta array, (1, 2, 3, 4) -> (4, 2, 3, 1)
 * Transpose z[0], z[1], z[2], z[3]
 *    -> z[4], z[4], z[2], z[2], z[3], z[3], z[1], z[1]
 */
.short 1175, 1175, 394, 394, 2444, 2444, 1219, 1219
.short 2300, 2300, 2117, 2117, 1455, 1455, 1607, 1607
.short 2443, 2443, 1179, 1179, 554, 554, 2186, 2186
.short 2303, 2303, 2237, 2237, 2926, 2926, 525, 525
.short 735, 735, 2768, 2768, 863, 863, 1230, 1230
.short 2572, 2572, 3010, 3010, 556, 556, 2266, 2266
.short 1684, 1684, 780, 780, 1239, 1239, 2954, 2954
.short 109, 109, 1031, 1031, 1292, 1292, 1745, 1745
.short 2688, 2688, 992, 992, 3061, 3061, 2596, 2596
.short 941, 941, 1021, 1021, 892, 892, 2390, 2390
.short 642, 642, 2377, 2377, 1868, 1868, 1482, 1482
.short 1540, 1540, 1678, 1678, 540, 540, 1626, 1626
.short 279, 279, 1173, 1173, 314, 314, 2573, 2573
.short 3096, 3096, 667, 667, 48, 48, 1920, 1920
.short 2229, 2229, 2606, 2606, 1041, 1041, 1692, 1692
.short 680, 680, 568, 568, 2746, 2746, 3312, 3312
/* For intt Len=4 - AIX Big Endian */
.short 2102, 2102, 2102, 2102, 2419, 2419, 2419, 2419
.short 855, 855, 855, 855, 219, 219, 219, 219
.short 1848, 1848, 1848, 1848, 2681, 2681, 2681, 2681
.short 682, 682, 682, 682, 712, 712, 712, 712
.short 1795, 1795, 1795, 1795, 927, 927, 927, 927
.short 1891, 1891, 1891, 1891, 461, 461, 461, 461
.short 2522, 2522, 2522, 2522, 2877, 2877, 2877, 2877
.short 1010, 1010, 1010, 1010, 1894, 1894, 1894, 1894
.short 2009, 2009, 2009, 2009, 1414, 1414, 1414, 1414
.short 464, 464, 464, 464, 3296, 3296, 3296, 3296
.short 816, 816, 816, 816, 2697, 2697, 2697, 2697
.short 2679, 2679, 2679, 2679, 1352, 1352, 1352, 1352
.short 1052, 1052, 1052, 1052, 1274, 1274, 1274, 1274
.short 2132, 2132, 2132, 2132, 1025, 1025, 1025, 1025
.short 76, 76, 76, 76, 1573, 1573, 1573, 1573
.short 3040, 3040, 3040, 3040, 2998, 2998, 2998, 2998

/* For intt Len=8 and others */
.short  2508, 2508, 2508, 2508, 2508, 2508, 2508, 2508
.short  1355, 1355, 1355, 1355, 1355, 1355, 1355, 1355
.short  450, 450, 450, 450, 450, 450, 450, 450
.short  936, 936, 936, 936, 936, 936, 936, 936
.short  447, 447, 447, 447, 447, 447, 447, 447
.short  2794, 2794, 2794, 2794, 2794, 2794, 2794, 2794
.short  1235, 1235, 1235, 1235, 1235, 1235, 1235, 1235
.short  1903, 1903, 1903, 1903, 1903, 1903, 1903, 1903
.short  1996, 1996, 1996, 1996, 1996, 1996, 1996, 1996
.short  1089, 1089, 1089, 1089, 1089, 1089, 1089, 1089
.short  3273, 3273, 3273, 3273, 3273, 3273, 3273, 3273
.short  283, 283, 283, 283, 283, 283, 283, 283
.short  1853, 1853, 1853, 1853, 1853, 1853, 1853, 1853
.short  1990, 1990, 1990, 1990, 1990, 1990, 1990, 1990
.short  882, 882, 882, 882, 882, 882, 882, 882
.short  3033, 3033, 3033, 3033, 3033, 3033, 3033, 3033
.short  1583, 1583, 1583, 1583, 1583, 1583, 1583, 1583
.short  2760, 2760, 2760, 2760, 2760, 2760, 2760, 2760
.short  69, 69, 69, 69, 69, 69, 69, 69
.short  543, 543, 543, 543, 543, 543, 543, 543
.short  2532, 2532, 2532, 2532, 2532, 2532, 2532, 2532
.short  3136, 3136, 3136, 3136, 3136, 3136, 3136, 3136
.short  1410, 1410, 1410, 1410, 1410, 1410, 1410, 1410
.short  2267, 2267, 2267, 2267, 2267, 2267, 2267, 2267
.short  2481, 2481, 2481, 2481, 2481, 2481, 2481, 2481
.short  1432, 1432, 1432, 1432, 1432, 1432, 1432, 1432
.short  2699, 2699, 2699, 2699, 2699, 2699, 2699, 2699
.short  687, 687, 687, 687, 687, 687, 687, 687
.short  40, 40, 40, 40, 40, 40, 40, 40
.short  749, 749, 749, 749, 749, 749, 749, 749
.short  1600, 1600, 1600, 1600, 1600, 1600, 1600, 1600
