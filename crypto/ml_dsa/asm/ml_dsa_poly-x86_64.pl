#! /usr/bin/env perl
#
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Copyright (c) 2026 Intel Corporation. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

###############################################################################
# ML-DSA AVX2 Polynomial Arithmetic Routines
#
# Description:
#   AVX2 implementations of the ML-DSA polynomial operations used by signing
#   and verification (FIPS 204): HighBits, LowBits and MakeHint for both
#   gamma2 values and infinity norm checks.
#
# Notes:
#   - Each routine processes 256 32-bit coefficients, 8 per loop iteration,
#     with a fixed trip count and unaligned loads/stores
#   - %r10 holds the byte offset into the polynomial
#   - Only YMM0-YMM5 are used (volatile on SysV and Win64) and no stack
#     frame is set up; the registers are cleared before returning
#   - x86_64-xlate.pl handles Win64 argument translation; unwind records
#     cover its RDI/RSI saves in the caller's shadow space
#   - Must be kept functionally synchronized with the C implementations
#     in ml_dsa_poly.h and ml_dsa_key_compress.c
#   - The assembler AVX2 check matches ml_dsa_ntt-x86_64.pl, so these
#     routines are real whenever ossl_ml_dsa_x86_avx2_capable() is nonzero
###############################################################################

# $output is the last argument if it looks like a file (it has an extension)
# $flavour is the first argument if it doesn't look like a file
$output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\.\w+$| ? pop : undef;
$flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\.| ? shift : undef;

$win64 = 0;
$win64 = 1 if ($flavour =~ /[nm]asm|mingw64/ || $output =~ /\.asm$/);
$hidden = $win64 ? '#' : '.hidden';

$avx2 = 0;

$0 =~ m/(.*[\/\\])[^\/\\]+$/;
$dir = $1;
($xlate = "${dir}x86_64-xlate.pl" and -f $xlate)
  or ($xlate = "${dir}../../perlasm/x86_64-xlate.pl" and -f $xlate)
  or die "can't locate x86_64-xlate.pl";

# Keep this assembler AVX2 check in sync with ml_dsa_ntt-x86_64.pl:
# ossl_ml_dsa_x86_avx2_capable() also gates these polynomial kernels.
if (`$ENV{CC} -Wa,-v -c -o /dev/null -x assembler /dev/null 2>&1` =~ /GNU assembler version ([2-9]\.[0-9]+)/) {
  $avx2 = ($1 >= 2.22);
}

if (!$avx2
  && $win64
  && ($flavour =~ /nasm/ || $ENV{ASM} =~ /nasm/)
  && `nasm -v 2>&1` =~ /NASM version ([2-9]\.[0-9]+)(?:\.([0-9]+))?/)
{
  $avx2 = ($1 >= 2.10);
}

if (!$avx2 && `$ENV{CC} -v 2>&1` =~ /((?:clang|LLVM) version|.*based on LLVM) ([0-9]+\.[0-9]+)/) {
    $avx2 = ($2>=3.3); # minimal tested version for AVX2
}

open OUT, "| \"$^X\" \"$xlate\" $flavour \"$output\""
  or die "can't call $xlate: $!";
*STDOUT = *OUT;

my $code = '';

if ($avx2>0) {{{

###############################################################################
# reduce_once
#
# Description:
#   Maps 8 coefficients from [0, 2Q) to [0, Q). The unsigned minimum selects
#   x when x - Q wraps around.
#
# Parameters:
#   x   - YMM with input/output coefficients
#   q   - YMM loaded with Q
#   tmp - scratch YMM
#
# Side effects:
#   Clobbers q, tmp
###############################################################################
sub reduce_once {
    my ($x, $q, $tmp) = @_;

    $code .= <<___;
    vpbroadcastd ml_dsa_q(%rip), $q
    vpsubd  $q, $x, $tmp
    vpminud $tmp, $x, $x
___
}

###############################################################################
# high_bits
#
# Description:
#   Computes HighBits(r) of 8 coefficients for gamma2 = (Q-1)/divisor
#   (FIPS 204, Algorithm 36) without division:
#     h = ((((r + 127) >> 7) * mul + round) >> shift)
#   The top interval, including the r = Q-1 special case, wraps to 0: by
#   masking with 15 for /32, or by zeroing values above 43 for /88.
#
# Parameters:
#   divisor - 32 or 88
#   r       - YMM with input coefficients in [0, Q); preserved
#   h       - YMM for the output high parts
#   tmp0    - scratch YMM
#   tmp1    - scratch YMM (used for /88 only)
#
# Side effects:
#   Clobbers tmp0, tmp1
###############################################################################
sub high_bits {
    my ($divisor, $r, $h, $tmp0, $tmp1) = @_;
    my $shift = ($divisor == 32) ? 22 : 24;

    $code .= <<___;
    vpbroadcastd ml_dsa_hb_add(%rip), $tmp0
    vpaddd  $tmp0, $r, $h
    vpsrld  \$7, $h, $h
    vpbroadcastd ml_dsa_hb_mul_${divisor}(%rip), $tmp0
    vpmulld $tmp0, $h, $h
    vpbroadcastd ml_dsa_hb_round_${divisor}(%rip), $tmp0
    vpaddd  $tmp0, $h, $h
    vpsrld  \$$shift, $h, $h
___
    if ($divisor == 32) {
        $code .= <<___;
    vpbroadcastd ml_dsa_hb_mask_32(%rip), $tmp0
    vpand   $tmp0, $h, $h
___
    } else {
        $code .= <<___;
    vpbroadcastd ml_dsa_hb_max_88(%rip), $tmp0
    vpcmpgtd $tmp0, $h, $tmp1
    vpandn  $h, $tmp1, $h
___
    }
}

###############################################################################
# low_bits
#
# Description:
#   Computes the signed LowBits(r) of 8 coefficients from r and HighBits(r)
#   (FIPS 204, Algorithm 36): l = r - h * 2*gamma2, minus Q if l > (Q-1)/2.
#
# Parameters:
#   divisor - 32 or 88
#   r       - YMM with input coefficients in [0, Q); replaced by low parts
#   h       - YMM with high parts from high_bits; preserved
#   tmp0    - scratch YMM
#   tmp1    - scratch YMM
#
# Side effects:
#   Clobbers tmp0, tmp1
###############################################################################
sub low_bits {
    my ($divisor, $r, $h, $tmp0, $tmp1) = @_;

    $code .= <<___;
    vpbroadcastd ml_dsa_2gamma2_${divisor}(%rip), $tmp0
    vpmulld $tmp0, $h, $tmp0
    vpsubd  $tmp0, $r, $r
    vpbroadcastd ml_dsa_q_half(%rip), $tmp0
    vpcmpgtd $tmp0, $r, $tmp1
    vpbroadcastd ml_dsa_q(%rip), $tmp0
    vpand   $tmp0, $tmp1, $tmp1
    vpsubd  $tmp1, $r, $r
___
}

$code .= <<___;
.text

###############################################################################
# ossl_ml_dsa_poly_chknorm_avx2
#
# Infinity norm check of a canonical polynomial (FIPS 204, Algorithm 7).
#
# C Prototype:
#   uint32_t ossl_ml_dsa_poly_chknorm_avx2(
#       const uint32_t *p, // (rdi) Input coefficient buffer
#       uint32_t bound     // (esi) Infinity norm bound
#   );
#
# Description:
#   |x| follows the scalar abs_mod_prime() convention. The whole polynomial
#   is always scanned.
#
# Inputs:
#   p     - coefficients in [0, Q)
#   bound - norm bound
#
# Output:
#   eax - 1 if any |x| >= bound, 0 otherwise
###############################################################################
.align 32
.globl  ossl_ml_dsa_poly_chknorm_avx2
$hidden ossl_ml_dsa_poly_chknorm_avx2
.type   ossl_ml_dsa_poly_chknorm_avx2,\@function,2
ossl_ml_dsa_poly_chknorm_avx2:
.cfi_startproc
    endbranch
    xor     %r10d, %r10d
    vmovd   %esi, %xmm2
    vpbroadcastd %xmm2, %ymm2           # ymm2 = bound
    vpxor   %ymm3, %ymm3, %ymm3         # ymm3 = accumulated failures
    vpbroadcastd ml_dsa_q_half(%rip), %ymm5

.align 32
.Lchknorm_loop:
    vmovdqu (%rdi,%r10), %ymm0
    vpbroadcastd ml_dsa_q(%rip), %ymm4
    vpsubd  %ymm0, %ymm4, %ymm1
    # Preserve abs_mod_prime(): the midpoint (Q-1)/2 maps to Q-x, not x.
    vpcmpgtd %ymm0, %ymm5, %ymm4
    vpblendvb %ymm4, %ymm0, %ymm1, %ymm0
    # |x| >= bound <=> max(|x|, bound) == |x|
    vpmaxud %ymm2, %ymm0, %ymm1
    vpcmpeqd %ymm0, %ymm1, %ymm1
    vpor    %ymm1, %ymm3, %ymm3

    add     \$8*4, %r10
    cmp     \$256*4, %r10
    jb      .Lchknorm_loop

    xor     %eax, %eax
    vptest  %ymm3, %ymm3
    setnz   %al

    vpxor   %ymm0, %ymm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vpxor   %ymm3, %ymm3, %ymm3
    vpxor   %ymm4, %ymm4, %ymm4
    vpxor   %ymm5, %ymm5, %ymm5
    vzeroupper
    ret
.cfi_endproc
.size   ossl_ml_dsa_poly_chknorm_avx2, .-ossl_ml_dsa_poly_chknorm_avx2

###############################################################################
# ossl_ml_dsa_poly_chknorm_signed_avx2
#
# Infinity norm check of a signed polynomial (FIPS 204, Algorithm 7).
#
# C Prototype:
#   uint32_t ossl_ml_dsa_poly_chknorm_signed_avx2(
#       const uint32_t *p, // (rdi) Input coefficient buffer
#       uint32_t bound     // (esi) Infinity norm bound
#   );
#
# Description:
#   |x| is computed with vpabsd and compared unsigned, so abs(INT32_MIN)
#   = 2^31 is handled. The whole polynomial is always scanned.
#
# Inputs:
#   p     - signed 32-bit coefficients
#   bound - norm bound
#
# Output:
#   eax - 1 if any |x| >= bound, 0 otherwise
###############################################################################
.align 32
.globl  ossl_ml_dsa_poly_chknorm_signed_avx2
$hidden ossl_ml_dsa_poly_chknorm_signed_avx2
.type   ossl_ml_dsa_poly_chknorm_signed_avx2,\@function,2
ossl_ml_dsa_poly_chknorm_signed_avx2:
.cfi_startproc
    endbranch
    xor     %r10d, %r10d
    vmovd   %esi, %xmm2
    vpbroadcastd %xmm2, %ymm2           # ymm2 = bound
    vpxor   %ymm3, %ymm3, %ymm3         # ymm3 = accumulated failures

.align 32
.Lchknorm_signed_loop:
    vmovdqu (%rdi,%r10), %ymm0
    vpabsd  %ymm0, %ymm0
    # |x| >= bound <=> max(|x|, bound) == |x|
    vpmaxud %ymm2, %ymm0, %ymm1
    vpcmpeqd %ymm0, %ymm1, %ymm1
    vpor    %ymm1, %ymm3, %ymm3

    add     \$8*4, %r10
    cmp     \$256*4, %r10
    jb      .Lchknorm_signed_loop

    xor     %eax, %eax
    vptest  %ymm3, %ymm3
    setnz   %al

    vpxor   %ymm0, %ymm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vpxor   %ymm3, %ymm3, %ymm3
    vpxor   %ymm4, %ymm4, %ymm4
    vpxor   %ymm5, %ymm5, %ymm5
    vzeroupper
    ret
.cfi_endproc
.size   ossl_ml_dsa_poly_chknorm_signed_avx2, .-ossl_ml_dsa_poly_chknorm_signed_avx2
___

###############################################################################
# Rounding routines, generated for gamma2 = (Q-1)/32 (ML-DSA-65/87) and
# gamma2 = (Q-1)/88 (ML-DSA-44). The C callers select the set by gamma2.
###############################################################################
for my $d (32, 88) {
    my $hmax = ($d == 32) ? 15 : 43;

$code .= <<___;

###############################################################################
# ossl_ml_dsa_poly_high_bits_${d}_avx2
#
# HighBits with gamma2 = (Q-1)/$d (FIPS 204, Algorithm 37).
#
# C Prototype:
#   void ossl_ml_dsa_poly_high_bits_${d}_avx2(
#       const uint32_t *in, // (rdi) Input coefficient buffer
#       uint32_t *out       // (rsi) Output coefficient buffer
#   );
#
# Inputs:
#   in - coefficients in [0, Q)
#
# Output:
#   out - high parts, in [0, $hmax]; may alias in
###############################################################################
.align 32
.globl  ossl_ml_dsa_poly_high_bits_${d}_avx2
$hidden ossl_ml_dsa_poly_high_bits_${d}_avx2
.type   ossl_ml_dsa_poly_high_bits_${d}_avx2,\@function,2
ossl_ml_dsa_poly_high_bits_${d}_avx2:
.cfi_startproc
    endbranch
    xor     %r10d, %r10d

.align 32
.Lhigh_bits_${d}_loop:
    vmovdqu (%rdi,%r10), %ymm0
___
    high_bits($d, "%ymm0", "%ymm1", "%ymm4", "%ymm5");
$code .= <<___;
    vmovdqu %ymm1, (%rsi,%r10)

    add     \$8*4, %r10
    cmp     \$256*4, %r10
    jb      .Lhigh_bits_${d}_loop

    vpxor   %ymm0, %ymm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vpxor   %ymm3, %ymm3, %ymm3
    vpxor   %ymm4, %ymm4, %ymm4
    vpxor   %ymm5, %ymm5, %ymm5
    vzeroupper
    ret
.cfi_endproc
.size   ossl_ml_dsa_poly_high_bits_${d}_avx2, .-ossl_ml_dsa_poly_high_bits_${d}_avx2

###############################################################################
# ossl_ml_dsa_poly_low_bits_${d}_avx2
#
# LowBits with gamma2 = (Q-1)/$d (FIPS 204, Algorithm 38).
#
# C Prototype:
#   void ossl_ml_dsa_poly_low_bits_${d}_avx2(
#       const uint32_t *in, // (rdi) Input coefficient buffer
#       uint32_t *out       // (rsi) Output coefficient buffer
#   );
#
# Inputs:
#   in - coefficients in [0, Q)
#
# Output:
#   out - signed low parts; may alias in
###############################################################################
.align 32
.globl  ossl_ml_dsa_poly_low_bits_${d}_avx2
$hidden ossl_ml_dsa_poly_low_bits_${d}_avx2
.type   ossl_ml_dsa_poly_low_bits_${d}_avx2,\@function,2
ossl_ml_dsa_poly_low_bits_${d}_avx2:
.cfi_startproc
    endbranch
    xor     %r10d, %r10d

.align 32
.Llow_bits_${d}_loop:
    vmovdqu (%rdi,%r10), %ymm0
___
    high_bits($d, "%ymm0", "%ymm1", "%ymm4", "%ymm5");
    low_bits($d, "%ymm0", "%ymm1", "%ymm4", "%ymm5");
$code .= <<___;
    vmovdqu %ymm0, (%rsi,%r10)

    add     \$8*4, %r10
    cmp     \$256*4, %r10
    jb      .Llow_bits_${d}_loop

    vpxor   %ymm0, %ymm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vpxor   %ymm3, %ymm3, %ymm3
    vpxor   %ymm4, %ymm4, %ymm4
    vpxor   %ymm5, %ymm5, %ymm5
    vzeroupper
    ret
.cfi_endproc
.size   ossl_ml_dsa_poly_low_bits_${d}_avx2, .-ossl_ml_dsa_poly_low_bits_${d}_avx2

###############################################################################
# ossl_ml_dsa_poly_make_hint_${d}_avx2
#
# MakeHint with gamma2 = (Q-1)/$d (FIPS 204, Algorithms 7 and 39).
#
# C Prototype:
#   void ossl_ml_dsa_poly_make_hint_${d}_avx2(
#       const uint32_t *ct0, // (rdi) c*t0 coefficient buffer
#       const uint32_t *cs2, // (rsi) c*s2 coefficient buffer
#       const uint32_t *w,   // (rdx) w coefficient buffer
#       uint32_t *out        // (rcx) Output hint buffer
#   );
#
# Description:
#   out = [HighBits(w - cs2) != HighBits(w - cs2 + ct0)]
#
# Inputs:
#   ct0, cs2, w - coefficients in [0, Q)
#
# Output:
#   out - hints, each 0 or 1
###############################################################################
.align 32
.globl  ossl_ml_dsa_poly_make_hint_${d}_avx2
$hidden ossl_ml_dsa_poly_make_hint_${d}_avx2
.type   ossl_ml_dsa_poly_make_hint_${d}_avx2,\@function,4
ossl_ml_dsa_poly_make_hint_${d}_avx2:
.cfi_startproc
    endbranch
    xor     %r10d, %r10d

.align 32
.Lmake_hint_${d}_loop:
    vmovdqu (%rdx,%r10), %ymm0
    vpsubd  (%rsi,%r10), %ymm0, %ymm0
    vpbroadcastd ml_dsa_q(%rip), %ymm4
    vpaddd  %ymm4, %ymm0, %ymm0
___
    reduce_once("%ymm0", "%ymm4", "%ymm5");
    high_bits($d, "%ymm0", "%ymm1", "%ymm4", "%ymm5");
$code .= <<___;
    vmovdqa %ymm1, %ymm2                # ymm2 = HighBits(w - cs2)
    vpaddd  (%rdi,%r10), %ymm0, %ymm0
___
    reduce_once("%ymm0", "%ymm4", "%ymm5");
    high_bits($d, "%ymm0", "%ymm1", "%ymm4", "%ymm5");
$code .= <<___;
    vpcmpeqd %ymm1, %ymm2, %ymm1
    vpbroadcastd ml_dsa_one(%rip), %ymm4
    vpandn  %ymm4, %ymm1, %ymm1
    vmovdqu %ymm1, (%rcx,%r10)

    add     \$8*4, %r10
    cmp     \$256*4, %r10
    jb      .Lmake_hint_${d}_loop

    vpxor   %ymm0, %ymm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vpxor   %ymm3, %ymm3, %ymm3
    vpxor   %ymm4, %ymm4, %ymm4
    vpxor   %ymm5, %ymm5, %ymm5
    vzeroupper
    ret
.cfi_endproc
.size   ossl_ml_dsa_poly_make_hint_${d}_avx2, .-ossl_ml_dsa_poly_make_hint_${d}_avx2
___
}

$code .= <<___;

.section    .rodata

# Modulus Q = 2^23 - 2^13 + 1 (FIPS 204, Table 1)
.align 4
ml_dsa_q:
    .long 8380417

# (Q-1)/2; low parts above this are reduced by Q
.align 4
ml_dsa_q_half:
    .long 4190208

.align 4
ml_dsa_one:
    .long 1

# HighBits constants (see high_bits)
.align 4
ml_dsa_hb_add:
    .long 127
.align 4
ml_dsa_hb_mul_32:
    .long 1025
.align 4
ml_dsa_hb_round_32:
    .long 2097152
.align 4
ml_dsa_hb_mask_32:
    .long 15
.align 4
ml_dsa_hb_mul_88:
    .long 11275
.align 4
ml_dsa_hb_round_88:
    .long 8388608
.align 4
ml_dsa_hb_max_88:
    .long 43

# 2*gamma2 for gamma2 = (Q-1)/32 and (Q-1)/88
.align 4
ml_dsa_2gamma2_32:
    .long 523776
.align 4
ml_dsa_2gamma2_88:
    .long 190464
___

if ($win64) {
    $code .= <<'___';
.text
.extern __imp_RtlVirtualUnwind
.type poly_se_handler,@abi-omnipotent
.align 16
poly_se_handler:
    push    %rsi
    push    %rdi
    push    %rbx
    push    %rbp
    push    %r12
    push    %r13
    push    %r14
    push    %r15
    pushfq
    sub     $64, %rsp

    # RSP stays unchanged in all kernels, including the translated prologues.
    # Restore RDI/RSI saved by xlate before its .LSEH_begin labels.
    mov     152(%r8), %rax          # context->Rsp
    mov     8(%rax), %rcx
    mov     16(%rax), %rdx
    mov     %rcx, 176(%r8)          # context->Rdi
    mov     %rdx, 168(%r8)          # context->Rsi

    mov     40(%r9), %rdi           # disp->ContextRecord
    mov     %r8, %rsi
    mov     $154, %ecx              # sizeof(CONTEXT)/8
    .long   0xa548f3fc              # cld; rep movsq

    mov     %r9, %rsi
    xor     %rcx, %rcx              # UNW_FLAG_NHANDLER
    mov     8(%rsi), %rdx           # disp->ImageBase
    mov     0(%rsi), %r8            # disp->ControlPc
    mov     16(%rsi), %r9           # disp->FunctionEntry
    mov     40(%rsi), %r10          # disp->ContextRecord
    lea     56(%rsi), %r11          # &disp->HandlerData
    lea     24(%rsi), %r12          # &disp->EstablisherFrame
    mov     %r10, 32(%rsp)
    mov     %r11, 40(%rsp)
    mov     %r12, 48(%rsp)
    mov     %rcx, 56(%rsp)
    call    *__imp_RtlVirtualUnwind(%rip)

    mov     $1, %eax                # ExceptionContinueSearch
    add     $64, %rsp
    popfq
    pop     %r15
    pop     %r14
    pop     %r13
    pop     %r12
    pop     %rbp
    pop     %rbx
    pop     %rdi
    pop     %rsi
    ret
.size poly_se_handler,.-poly_se_handler

.section .pdata
.align 4
    .rva .LSEH_begin_ossl_ml_dsa_poly_chknorm_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_chknorm_avx2
    .rva .Lossl_ml_dsa_poly_chknorm_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_chknorm_signed_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_chknorm_signed_avx2
    .rva .Lossl_ml_dsa_poly_chknorm_signed_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_high_bits_32_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_high_bits_32_avx2
    .rva .Lossl_ml_dsa_poly_high_bits_32_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_low_bits_32_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_low_bits_32_avx2
    .rva .Lossl_ml_dsa_poly_low_bits_32_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_make_hint_32_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_make_hint_32_avx2
    .rva .Lossl_ml_dsa_poly_make_hint_32_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_high_bits_88_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_high_bits_88_avx2
    .rva .Lossl_ml_dsa_poly_high_bits_88_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_low_bits_88_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_low_bits_88_avx2
    .rva .Lossl_ml_dsa_poly_low_bits_88_avx2_unwind
    .rva .LSEH_begin_ossl_ml_dsa_poly_make_hint_88_avx2
    .rva .LSEH_end_ossl_ml_dsa_poly_make_hint_88_avx2
    .rva .Lossl_ml_dsa_poly_make_hint_88_avx2_unwind

.section .xdata
.align 4
.Lossl_ml_dsa_poly_chknorm_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_chknorm_signed_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_high_bits_32_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_low_bits_32_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_make_hint_32_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_high_bits_88_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_low_bits_88_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
.Lossl_ml_dsa_poly_make_hint_88_avx2_unwind:
    .byte 9,0,0,0
    .rva poly_se_handler
___
}

}}} else {{{
# When AVX2 is not available, output stub functions that trap if called.
# ossl_ml_dsa_x86_avx2_capable() returns 0 in this case, so the stubs
# are never used.
$code .= <<___;
.text

.globl  ossl_ml_dsa_poly_chknorm_avx2
.globl  ossl_ml_dsa_poly_chknorm_signed_avx2
.globl  ossl_ml_dsa_poly_high_bits_32_avx2
.globl  ossl_ml_dsa_poly_low_bits_32_avx2
.globl  ossl_ml_dsa_poly_make_hint_32_avx2
.globl  ossl_ml_dsa_poly_high_bits_88_avx2
.globl  ossl_ml_dsa_poly_low_bits_88_avx2
.globl  ossl_ml_dsa_poly_make_hint_88_avx2
$hidden ossl_ml_dsa_poly_chknorm_avx2
$hidden ossl_ml_dsa_poly_chknorm_signed_avx2
$hidden ossl_ml_dsa_poly_high_bits_32_avx2
$hidden ossl_ml_dsa_poly_low_bits_32_avx2
$hidden ossl_ml_dsa_poly_make_hint_32_avx2
$hidden ossl_ml_dsa_poly_high_bits_88_avx2
$hidden ossl_ml_dsa_poly_low_bits_88_avx2
$hidden ossl_ml_dsa_poly_make_hint_88_avx2
.type   ossl_ml_dsa_poly_chknorm_avx2,\@abi-omnipotent
ossl_ml_dsa_poly_chknorm_avx2:
ossl_ml_dsa_poly_chknorm_signed_avx2:
ossl_ml_dsa_poly_high_bits_32_avx2:
ossl_ml_dsa_poly_low_bits_32_avx2:
ossl_ml_dsa_poly_make_hint_32_avx2:
ossl_ml_dsa_poly_high_bits_88_avx2:
ossl_ml_dsa_poly_low_bits_88_avx2:
ossl_ml_dsa_poly_make_hint_88_avx2:
    .byte   0x0f,0x0b       # ud2
    ret
.size   ossl_ml_dsa_poly_chknorm_avx2, .-ossl_ml_dsa_poly_chknorm_avx2
___
}}}

print $code;
close STDOUT or die "error closing STDOUT: $!";
