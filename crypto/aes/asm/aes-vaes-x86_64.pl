#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Erase the working state of the AVX-512 intrinsic implementations: zero a
# caller-supplied array of 64-byte blocks and clear the caller-clobbered
# register state.  The AES VAES code uses it for its temporary broadcast key
# schedule and the ML-KEM AVX-512 kernels for their working polynomial.

$output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\.\w+$| ? pop : undef;
$flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\.| ? shift : undef;

$win64 = 0;
$win64 = 1 if ($flavour =~ /[nm]asm|mingw64/ || $output =~ /\.asm$/);

$avx512vaes = 0;

$0 =~ m/(.*[\/\\])[^\/\\]+$/;
$dir = $1;
($xlate = "${dir}x86_64-xlate.pl" and -f $xlate)
    or ($xlate = "${dir}../../perlasm/x86_64-xlate.pl" and -f $xlate)
    or die "can't locate x86_64-xlate.pl";

if (`$ENV{CC} -Wa,-v -c -o /dev/null -x assembler /dev/null 2>&1`
        =~ /GNU assembler version ([2-9]\.[0-9]+)/) {
    $avx512vaes = ($1 >= 2.30);
}

if (!$avx512vaes && $win64
        && ($flavour =~ /nasm/ || $ENV{ASM} =~ /nasm/)
        && `nasm -v 2>&1`
            =~ /NASM version ([2-9]\.[0-9]+)(?:\.([0-9]+))?/) {
    $avx512vaes = ($1 == 2.13 && $2 >= 3) + ($1 >= 2.14);
}

if (!$avx512vaes && $win64
        && ($flavour =~ /masm/ || $ENV{ASM} =~ /ml64/)
        && `ml64 2>&1` =~ /Version ([0-9]+\.[0-9]+)\./) {
    $avx512vaes = ($1 >= 14.16);
}

if (!$avx512vaes && `$ENV{CC} -v 2>&1`
        =~ /(Apple)?\s*((?:clang|LLVM) version|.*based on LLVM) ([0-9]+)\.([0-9]+)\.([0-9]+)?/) {
    $ver = $3 + $4 / 100.0 + $5 / 10000.0;
    if ($1) {
        $avx512vaes = ($ver >= 10.0001);
    } else {
        $avx512vaes = ($ver >= 7.0);
    }
}

if (!$avx512vaes && `$ENV{CC} -x c /dev/null -dM -E 2>/dev/null`
        =~ /#define __clang_major__\s+([0-9]+)/) {
    $avx512vaes = ($1 >= 11); # icx started with clang 11
}

open OUT, "| \"$^X\" \"$xlate\" $flavour \"$output\""
    or die "can't call $xlate: $!";
*STDOUT = *OUT;

$blocks = $win64 ? "%rcx" : "%rdi";
$num_blocks = $win64 ? "%rdx" : "%rsi";

$code = <<___;
.text

.globl  ossl_avx512_cleanup_eligible
.hidden ossl_avx512_cleanup_eligible
.type   ossl_avx512_cleanup_eligible,\@abi-omnipotent
.align  16
ossl_avx512_cleanup_eligible:
.cfi_startproc
    endbranch
___

if ($avx512vaes) {
    $code .= <<___;
    mov \$1,%eax
    ret
.cfi_endproc
.size ossl_avx512_cleanup_eligible,.-ossl_avx512_cleanup_eligible

# void ossl_avx512_cleanup(void *blocks, size_t num_blocks);
#
# num_blocks counts the 64-byte blocks to zero at blocks, which may be NULL
# when num_blocks is 0. The caller invokes this only after AVX-512 use, so
# AVX-512 instructions are already safe to execute.
# On Win64, the caller's epilogue restores the ABI-preserved low 128 bits of
# XMM6-XMM15 if it used them. Their volatile upper lanes are cleared here.
.globl  ossl_avx512_cleanup
.hidden ossl_avx512_cleanup
.type   ossl_avx512_cleanup,\@abi-omnipotent
.align  32
ossl_avx512_cleanup:
.cfi_startproc
    endbranch
    vpxord %zmm0,%zmm0,%zmm0
    test $num_blocks,$num_blocks
    jz .Lavx512_clear_registers

.Lavx512_clear_blocks:
    vmovdqu64 %zmm0,($blocks)
    add \$64,$blocks
    dec $num_blocks
    jnz .Lavx512_clear_blocks

.Lavx512_clear_registers:
___

    if ($win64) {
        $code .= <<___;
    # The low 128 bits of XMM6-XMM15 are nonvolatile on Win64. Preserve
    # them, while clearing all of ZMM0-ZMM5 here.
___
        for ($i = 0; $i <= 5; $i++) {
            $code .= "    vpxor %xmm$i,%xmm$i,%xmm$i\n";
        }
    }

    for ($i = 16; $i <= 31; $i++) {
        $code .= "    vpxord %zmm$i,%zmm$i,%zmm$i\n";
    }

    if ($win64) {
        $code .= <<___;
    # Clear the volatile upper lanes of ZMM6-ZMM15 last.
    vzeroupper

    # Clear the Win64 volatile general-purpose registers used by the caller.
    xor %eax,%eax
    xor %ecx,%ecx
    xor %edx,%edx
    xor %r8d,%r8d
    xor %r9d,%r9d
    xor %r10d,%r10d
    xor %r11d,%r11d
___
    } else {
        $code .= <<___;
    # VZEROALL clears ZMM0-ZMM15, but does not affect ZMM16-ZMM31.
    vzeroall

    # Clear the SysV volatile general-purpose registers used by the caller.
    xor %eax,%eax
    xor %ecx,%ecx
    xor %edx,%edx
    xor %esi,%esi
    xor %edi,%edi
    xor %r8d,%r8d
    xor %r9d,%r9d
    xor %r10d,%r10d
    xor %r11d,%r11d
___
    }

    $code .= <<___;
    ret
.cfi_endproc
.size ossl_avx512_cleanup,.-ossl_avx512_cleanup
___
} else {
    $code .= <<___;
    xor %eax,%eax
    ret
.cfi_endproc
.size ossl_avx512_cleanup_eligible,.-ossl_avx512_cleanup_eligible

.globl  ossl_avx512_cleanup
.hidden ossl_avx512_cleanup
.type   ossl_avx512_cleanup,\@abi-omnipotent
ossl_avx512_cleanup:
.cfi_startproc
    endbranch
    .byte 0x0f,0x0b                # ud2
    ret
.cfi_endproc
.size ossl_avx512_cleanup,.-ossl_avx512_cleanup
___
}

print $code;

close STDOUT or die "error closing STDOUT: $!";
