#! /usr/bin/env perl
# This file is dual-licensed, meaning that you can use it under your
# choice of either of the following two licenses:
#
# Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License"). You can obtain
# a copy in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html
#
# or
#
# Copyright (c) 2022, Hongren (Zenithal) Zheng <i@zenithal.me>
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
# "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
# LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
# A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
# OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
# LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
# DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
# THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use strict;
use warnings;

use FindBin qw($Bin);
use lib "$Bin";
use lib "$Bin/../../perlasm";
use riscv;

# $output is the last argument if it looks like a file (it has an extension)
# $flavour is the first argument if it doesn't look like a file
my $output = $#ARGV >= 0 && $ARGV[$#ARGV] =~ m|\.\w+$| ? pop : undef;
my $flavour = $#ARGV >= 0 && $ARGV[0] !~ m|\.| ? shift : undef;

$output and open STDOUT,">$output";

################################################################################
# Utility functions to help with keeping track of which registers to stack/
# unstack when entering / exiting routines.
################################################################################
{
    # Callee-saved registers
    my @callee_saved = map("x$_",(2,8,9,18..27));
    # Caller-saved registers
    my @caller_saved = map("x$_",(1,5..7,10..17,28..31));
    my @must_save;
    sub use_reg {
        my $reg = shift;
        if (grep(/^$reg$/, @callee_saved)) {
            push(@must_save, $reg);
        } elsif (!grep(/^$reg$/, @caller_saved)) {
            # Register is not usable!
            die("Unusable register ".$reg);
        }
        return $reg;
    }
    sub use_regs {
        return map(use_reg("x$_"), @_);
    }
    sub save_regs {
        my $ret = '';
        my $stack_reservation = ($#must_save + 1) * 8;
        my $stack_offset = $stack_reservation;
        if ($stack_reservation % 16) {
            $stack_reservation += 8;
        }
        $ret.="    addi    sp,sp,-$stack_reservation\n";
        foreach (@must_save) {
            $stack_offset -= 8;
            $ret.="    sd      $_,$stack_offset(sp)\n";
        }
        return $ret;
    }
    sub load_regs {
        my $ret = '';
        my $stack_reservation = ($#must_save + 1) * 8;
        my $stack_offset = $stack_reservation;
        if ($stack_reservation % 16) {
            $stack_reservation += 8;
        }
        foreach (@must_save) {
            $stack_offset -= 8;
            $ret.="    ld      $_,$stack_offset(sp)\n";
        }
        $ret.="    addi    sp,sp,$stack_reservation\n";
        return $ret;
    }
    sub clear_regs {
        @must_save = ();
    }
}

################################################################################
# Register assignment for rv64i_zkne_encrypt and rv64i_zknd_decrypt
################################################################################

# Registers to hold AES state (called s0-s3 or y0-y3 elsewhere)
my ($Q0,$Q1,$Q2,$Q3) = use_regs(6..9);

# Function arguments (x10-x12 are a0-a2 in the ABI)
# Input block pointer, output block pointer, key pointer
my ($INP,$OUTP,$KEYP) = use_regs(10..12);

# Temporaries
my ($T0,$T1) = use_regs(13..14);

# Loop counter
my ($loopcntr) = use_regs(30);

# Pure RV64I bytewise helpers (no Zbb or Zicclsm requirement; no out-of-bounds reads).
sub ld64_u {
    my ($dst, $base, $off, $tmp) = @_;
    my $ret = "    lbu     $dst,$off($base)\n";
    for (my $b = 1; $b < 8; $b++) {
        my $o = $off + $b;
        my $s = $b * 8;
        $ret .= "    lbu     $tmp,$o($base)\n";
        $ret .= "    slli    $tmp,$tmp,$s\n";
        $ret .= "    or      $dst,$dst,$tmp\n";
    }
    return $ret;
}

sub sd64_u {
    my ($src, $base, $off, $tmp) = @_;
    my $ret = "    sb      $src,$off($base)\n";
    for (my $b = 1; $b < 8; $b++) {
        my $o = $off + $b;
        my $s = $b * 8;
        $ret .= "    srli    $tmp,$src,$s\n";
        $ret .= "    sb      $tmp,$o($base)\n";
    }
    return $ret;
}

sub lwu32_u {
    my ($dst, $base, $off, $tmp) = @_;
    my $ret = "    lbu     $dst,$off($base)\n";
    for (my $b = 1; $b < 4; $b++) {
        my $o = $off + $b;
        my $s = $b * 8;
        $ret .= "    lbu     $tmp,$o($base)\n";
        $ret .= "    slli    $tmp,$tmp,$s\n";
        $ret .= "    or      $dst,$dst,$tmp\n";
    }
    return $ret;
}

sub sw32_u {
    my ($src, $base, $off, $tmp) = @_;
    my $ret = "    sb      $src,$off($base)\n";
    for (my $b = 1; $b < 4; $b++) {
        my $o = $off + $b;
        my $s = $b * 8;
        $ret .= "    srli    $tmp,$src,$s\n";
        $ret .= "    sb      $tmp,$o($base)\n";
    }
    return $ret;
}

sub ld_u64_key {
    my ($aligned, $dst, $base, $off) = @_;
    return "    ld      $dst,$off($base)\n" if $aligned;
    my $addr = $off ? "    addi    x15,$base,$off\n" : "    mv      x15,$base\n";
    return $addr
         . "    jal     x31,.L_aes_zkn_ld64_u\n"
         . "    mv      $dst,x16\n";
}

sub sd_u64_key {
    my ($aligned, $src, $base, $off) = @_;
    return "    sd      $src,$off($base)\n" if $aligned;
    my $addr = $off ? "    addi    x15,$base,$off\n" : "    mv      x15,$base\n";
    return $addr
         . "    mv      x16,$src\n"
         . "    jal     x31,.L_aes_zkn_sd64_u\n";
}

################################################################################
# void rv64i_zkne_encrypt(const unsigned char *in, unsigned char *out,
#   const AES_KEY *key);
################################################################################
my $code .= <<___;
.text
.balign 16
.L_aes_zkn_ld64_u:
@{[ld64_u("x16", "x15", 0, "x17")]}
    jalr    zero,0(x31)

.balign 16
.L_aes_zkn_sd64_u:
@{[sd64_u("x16", "x15", 0, "x17")]}
    jalr    zero,0(x31)

.balign 16
.globl rv64i_zkne_encrypt
.type   rv64i_zkne_encrypt,\@function
rv64i_zkne_encrypt:
___

$code .= save_regs();

$code .= <<___;
    or      x5,$INP,$OUTP
    or      x5,x5,$KEYP
    andi    x5,x5,7
    bnez    x5,.Lzkne_enc_u

    # Load input to block cipher
    ld      $Q0,0($INP)
    ld      $Q1,8($INP)

    # Load key
    ld      $T0,0($KEYP)
    ld      $T1,8($KEYP)

    # Load number of rounds
    lwu     $loopcntr,240($KEYP)

    # initial transformation
    xor     $Q0,$Q0,$T0
    xor     $Q1,$Q1,$T1

    # The main loop only executes the first N-1 rounds.
    add     $loopcntr,$loopcntr,-1

    # Do Nr - 1 rounds (final round is special)
1:
    @{[aes64esm $Q2,$Q0,$Q1]}
    @{[aes64esm $Q3,$Q1,$Q0]}

    # Update key ptr to point to next key in schedule
    add     $KEYP,$KEYP,16

    # Grab next key in schedule
    ld      $T0,0($KEYP)
    ld      $T1,8($KEYP)
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1

    add     $loopcntr,$loopcntr,-1
    bgtz    $loopcntr,1b

    # final round
    @{[aes64es $Q2,$Q0,$Q1]}
    @{[aes64es $Q3,$Q1,$Q0]}

    # since not added 16 before
    ld      $T0,16($KEYP)
    ld      $T1,24($KEYP)
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1

    sd      $Q0,0($OUTP)
    sd      $Q1,8($OUTP)
    j       .Lzkne_enc_done

.Lzkne_enc_u:
    # Unaligned path: load full input before storing output to preserve overlap safety.
@{[ld64_u($Q0, $INP, 0, "x5")]}
@{[ld64_u($Q1, $INP, 8, "x5")]}
@{[ld64_u($T0, $KEYP, 0, "x5")]}
@{[ld64_u($T1, $KEYP, 8, "x5")]}
@{[lwu32_u($loopcntr, $KEYP, 240, "x5")]}

    xor     $Q0,$Q0,$T0
    xor     $Q1,$Q1,$T1
    add     $loopcntr,$loopcntr,-1

2:
    @{[aes64esm $Q2,$Q0,$Q1]}
    @{[aes64esm $Q3,$Q1,$Q0]}
    add     $KEYP,$KEYP,16
@{[ld64_u($T0, $KEYP, 0, "x5")]}
@{[ld64_u($T1, $KEYP, 8, "x5")]}
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1
    add     $loopcntr,$loopcntr,-1
    bgtz    $loopcntr,2b

    @{[aes64es $Q2,$Q0,$Q1]}
    @{[aes64es $Q3,$Q1,$Q0]}
@{[ld64_u($T0, $KEYP, 16, "x5")]}
@{[ld64_u($T1, $KEYP, 24, "x5")]}
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1
@{[sd64_u($Q0, $OUTP, 0, "x5")]}
@{[sd64_u($Q1, $OUTP, 8, "x5")]}

.Lzkne_enc_done:
    # Pop registers and return
___

$code .= load_regs();

$code .= <<___;
    ret
___

################################################################################
# void rv64i_zknd_decrypt(const unsigned char *in, unsigned char *out,
#   const AES_KEY *key);
################################################################################
$code .= <<___;
.text
.balign 16
.globl rv64i_zknd_decrypt
.type   rv64i_zknd_decrypt,\@function
rv64i_zknd_decrypt:
___

$code .= save_regs();

$code .= <<___;
    or      x5,$INP,$OUTP
    or      x5,x5,$KEYP
    andi    x5,x5,7
    bnez    x5,.Lzknd_dec_u

    # Load input to block cipher
    ld      $Q0,0($INP)
    ld      $Q1,8($INP)

    # Load number of rounds
    lwu     $loopcntr,240($KEYP)

    # Load the last key
    slli    $T0,$loopcntr,4
    add     $KEYP,$KEYP,$T0
    ld      $T0,0($KEYP)
    ld      $T1,8($KEYP)

    xor     $Q0,$Q0,$T0
    xor     $Q1,$Q1,$T1

    # The main loop only executes the first N-1 rounds.
    add     $loopcntr,$loopcntr,-1

    # Do Nr - 1 rounds (final round is special)
1:
    @{[aes64dsm $Q2,$Q0,$Q1]}
    @{[aes64dsm $Q3,$Q1,$Q0]}

    # Update key ptr to point to next key in schedule
    add     $KEYP,$KEYP,-16

    # Grab next key in schedule
    ld      $T0,0($KEYP)
    ld      $T1,8($KEYP)
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1

    add     $loopcntr,$loopcntr,-1
    bgtz    $loopcntr,1b

    # final round
    @{[aes64ds $Q2,$Q0,$Q1]}
    @{[aes64ds $Q3,$Q1,$Q0]}

    add     $KEYP,$KEYP,-16
    ld      $T0,0($KEYP)
    ld      $T1,8($KEYP)
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1

    sd      $Q0,0($OUTP)
    sd      $Q1,8($OUTP)
    j       .Lzknd_dec_done

.Lzknd_dec_u:
    # Unaligned path: load full input before storing output to preserve overlap safety.
@{[ld64_u($Q0, $INP, 0, "x5")]}
@{[ld64_u($Q1, $INP, 8, "x5")]}
@{[lwu32_u($loopcntr, $KEYP, 240, "x5")]}
    slli    $T0,$loopcntr,4
    add     $KEYP,$KEYP,$T0
@{[ld64_u($T0, $KEYP, 0, "x5")]}
@{[ld64_u($T1, $KEYP, 8, "x5")]}

    xor     $Q0,$Q0,$T0
    xor     $Q1,$Q1,$T1
    add     $loopcntr,$loopcntr,-1

2:
    @{[aes64dsm $Q2,$Q0,$Q1]}
    @{[aes64dsm $Q3,$Q1,$Q0]}
    add     $KEYP,$KEYP,-16
@{[ld64_u($T0, $KEYP, 0, "x5")]}
@{[ld64_u($T1, $KEYP, 8, "x5")]}
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1
    add     $loopcntr,$loopcntr,-1
    bgtz    $loopcntr,2b

    @{[aes64ds $Q2,$Q0,$Q1]}
    @{[aes64ds $Q3,$Q1,$Q0]}
    add     $KEYP,$KEYP,-16
@{[ld64_u($T0, $KEYP, 0, "x5")]}
@{[ld64_u($T1, $KEYP, 8, "x5")]}
    xor     $Q0,$Q2,$T0
    xor     $Q1,$Q3,$T1
@{[sd64_u($Q0, $OUTP, 0, "x5")]}
@{[sd64_u($Q1, $OUTP, 8, "x5")]}

.Lzknd_dec_done:
    # Pop registers and return
___

$code .= load_regs();

$code .= <<___;
    ret
___

clear_regs();

################################################################################
# Register assignment for rv64i_zkn[e/d]_set_[en/de]crypt_key
################################################################################

# Function arguments (x10-x12 are a0-a2 in the ABI)
# Pointer to user key, number of bits in key, key pointer
my ($UKEY,$BITS,$KEYP) = use_regs(10..12);

# Temporaries
my ($T0,$T1,$T2,$T3,$T4) = use_regs(6..8,13..14);

################################################################################
# utility functions for rv64i_zkne_set_encrypt_key
################################################################################
sub ke128enc {
    my $aligned = shift;
    my $rnum = 0;
    my $ret = '';
$ret .= ld_u64_key($aligned, $T0, $UKEY, 0);
$ret .= ld_u64_key($aligned, $T1, $UKEY, 8);
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
    while($rnum < 10) {
$ret .= <<___;
    @{[aes64ks1i   $T2,$T1,$rnum]}
    @{[aes64ks2    $T0,$T2,$T0]}
    @{[aes64ks2    $T1,$T0,$T1]}
    add         $KEYP,$KEYP,16
___
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
        $rnum++;
    }
    return $ret;
}

sub ke192enc {
    my $aligned = shift;
    my $rnum = 0;
    my $ret = '';
$ret .= ld_u64_key($aligned, $T0, $UKEY, 0);
$ret .= ld_u64_key($aligned, $T1, $UKEY, 8);
$ret .= ld_u64_key($aligned, $T2, $UKEY, 16);
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
$ret .= sd_u64_key($aligned, $T2, $KEYP, 16);
    while($rnum < 8) {
$ret .= <<___;
    @{[aes64ks1i   $T3,$T2,$rnum]}
    @{[aes64ks2    $T0,$T3,$T0]}
    @{[aes64ks2    $T1,$T0,$T1]}
___
        if ($rnum != 7) {
        # note that (8+1)*24 = 216, (12+1)*16 = 208
        # thus the last 8 bytes can be dropped
$ret .= <<___;
    @{[aes64ks2    $T2,$T1,$T2]}
___
        }
$ret .= <<___;
    add         $KEYP,$KEYP,24
___
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
        if ($rnum != 7) {
$ret .= sd_u64_key($aligned, $T2, $KEYP, 16);
        }
        $rnum++;
    }
    return $ret;
}

sub ke256enc {
    my $aligned = shift;
    my $rnum = 0;
    my $ret = '';
$ret .= ld_u64_key($aligned, $T0, $UKEY, 0);
$ret .= ld_u64_key($aligned, $T1, $UKEY, 8);
$ret .= ld_u64_key($aligned, $T2, $UKEY, 16);
$ret .= ld_u64_key($aligned, $T3, $UKEY, 24);
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
$ret .= sd_u64_key($aligned, $T2, $KEYP, 16);
$ret .= sd_u64_key($aligned, $T3, $KEYP, 24);
    while($rnum < 7) {
$ret .= <<___;
    @{[aes64ks1i   $T4,$T3,$rnum]}
    @{[aes64ks2    $T0,$T4,$T0]}
    @{[aes64ks2    $T1,$T0,$T1]}
    add         $KEYP,$KEYP,32
___
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
        if ($rnum != 6) {
        # note that (7+1)*32 = 256, (14+1)*16 = 240
        # thus the last 16 bytes can be dropped
$ret .= <<___;
    @{[aes64ks1i   $T4,$T1,0xA]}
    @{[aes64ks2    $T2,$T4,$T2]}
    @{[aes64ks2    $T3,$T2,$T3]}
___
$ret .= sd_u64_key($aligned, $T2, $KEYP, 16);
$ret .= sd_u64_key($aligned, $T3, $KEYP, 24);
        }
        $rnum++;
    }
    return $ret;
}

################################################################################
# void rv64i_zkne_set_encrypt_key(const unsigned char *userKey, const int bits,
#   AES_KEY *key)
################################################################################
sub AES_set_common {
    my ($tag, $ke128_fn, $ke192_fn, $ke256_fn) = @_;
    my $ke128_a = $ke128_fn->(1);
    my $ke192_a = $ke192_fn->(1);
    my $ke256_a = $ke256_fn->(1);
    my $ke128_u = $ke128_fn->(0);
    my $ke192_u = $ke192_fn->(0);
    my $ke256_u = $ke256_fn->(0);
    my $ret = '';
$ret .= <<___;
    or      x5,$UKEY,$KEYP
    andi    x5,x5,7
    bnez    x5,.L${tag}_u
    # Determine number of rounds from key size in bits
    li      $T0,128
    bne     $BITS,$T0,1f
    li      $T1,10          # key->rounds = 10 if bits == 128
    sw      $T1,240($KEYP)  # store key->rounds
$ke128_a
    j       .L${tag}_ok
1:
    li      $T0,192
    bne     $BITS,$T0,2f
    li      $T1,12          # key->rounds = 12 if bits == 192
    sw      $T1,240($KEYP)  # store key->rounds
$ke192_a
    j       .L${tag}_ok
2:
    li      $T1,14          # key->rounds = 14 if bits == 256
    li      $T0,256
    beq     $BITS,$T0,3f
    li      a0,-2           # If bits != 128, 192, or 256, return -2
    j       .L${tag}_ret
3:
    sw      $T1,240($KEYP)  # store key->rounds
$ke256_a
    j       .L${tag}_ok

.L${tag}_u:
    li      $T0,128
    bne     $BITS,$T0,4f
    li      $T1,10
@{[sw32_u($T1, $KEYP, 240, "x5")]}
$ke128_u
    j       .L${tag}_ok
4:
    li      $T0,192
    bne     $BITS,$T0,5f
    li      $T1,12
@{[sw32_u($T1, $KEYP, 240, "x5")]}
$ke192_u
    j       .L${tag}_ok
5:
    li      $T1,14
    li      $T0,256
    beq     $BITS,$T0,6f
    li      a0,-2
    j       .L${tag}_ret
6:
@{[sw32_u($T1, $KEYP, 240, "x5")]}
$ke256_u

.L${tag}_ok:
    li      a0,0
.L${tag}_ret:
___
    return $ret;
}
$code .= <<___;
.text
.balign 16
.globl rv64i_zkne_set_encrypt_key
.type   rv64i_zkne_set_encrypt_key,\@function
rv64i_zkne_set_encrypt_key:
___
$code .= save_regs();
$code .= AES_set_common("zkne_set", \&ke128enc, \&ke192enc, \&ke256enc);
$code .= load_regs();
$code .= <<___;
    ret
___

################################################################################
# utility functions for rv64i_zknd_set_decrypt_key
################################################################################
sub ke128dec {
    my $aligned = shift;
    my $rnum = 0;
    my $ret = '';
$ret .= ld_u64_key($aligned, $T0, $UKEY, 0);
$ret .= ld_u64_key($aligned, $T1, $UKEY, 8);
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
    while($rnum < 10) {
$ret .= <<___;
    @{[aes64ks1i   $T2,$T1,$rnum]}
    @{[aes64ks2    $T0,$T2,$T0]}
    @{[aes64ks2    $T1,$T0,$T1]}
    add         $KEYP,$KEYP,16
___
    # need to aes64im for [1:N-1] round keys
    # this is from the fact that aes64dsm subwords first then mix column
    # intuitively decryption needs to first mix column then subwords
    # however, for merging datapaths (encryption first subwords then mix column)
    # aes64dsm chooses to inverse the order of them, thus
    # transform should then be done on the round key
        if ($rnum < 9) {
$ret .= <<___;
    @{[aes64im     $T2,$T0]}
___
$ret .= sd_u64_key($aligned, $T2, $KEYP, 0);
$ret .= <<___;
    @{[aes64im     $T2,$T1]}
___
$ret .= sd_u64_key($aligned, $T2, $KEYP, 8);
        } else {
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
        }
        $rnum++;
    }
    return $ret;
}

sub ke192dec {
    my $aligned = shift;
    my $rnum = 0;
    my $ret = '';
$ret .= ld_u64_key($aligned, $T0, $UKEY, 0);
$ret .= ld_u64_key($aligned, $T1, $UKEY, 8);
$ret .= ld_u64_key($aligned, $T2, $UKEY, 16);
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
$ret .= <<___;
    @{[aes64im $T3,$T2]}
___
$ret .= sd_u64_key($aligned, $T3, $KEYP, 16);
    while($rnum < 8) {
$ret .= <<___;
    @{[aes64ks1i   $T3,$T2,$rnum]}
    @{[aes64ks2    $T0,$T3,$T0]}
    @{[aes64ks2    $T1,$T0,$T1]}
    add         $KEYP,$KEYP,24
___
        if ($rnum < 7) {
$ret .= <<___;
    @{[aes64im     $T3,$T0]}
___
$ret .= sd_u64_key($aligned, $T3, $KEYP, 0);
$ret .= <<___;
    @{[aes64im     $T3,$T1]}
___
$ret .= sd_u64_key($aligned, $T3, $KEYP, 8);
$ret .= <<___;
    # the reason is in ke192enc
    @{[aes64ks2    $T2,$T1,$T2]}
    @{[aes64im     $T3,$T2]}
___
$ret .= sd_u64_key($aligned, $T3, $KEYP, 16);
        } else { # rnum == 7
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
        }
        $rnum++;
    }
    return $ret;
}

sub ke256dec {
    my $aligned = shift;
    my $rnum = 0;
    my $ret = '';
$ret .= ld_u64_key($aligned, $T0, $UKEY, 0);
$ret .= ld_u64_key($aligned, $T1, $UKEY, 8);
$ret .= ld_u64_key($aligned, $T2, $UKEY, 16);
$ret .= ld_u64_key($aligned, $T3, $UKEY, 24);
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
$ret .= <<___;
    @{[aes64im $T4,$T2]}
___
$ret .= sd_u64_key($aligned, $T4, $KEYP, 16);
$ret .= <<___;
    @{[aes64im $T4,$T3]}
___
$ret .= sd_u64_key($aligned, $T4, $KEYP, 24);
    while($rnum < 7) {
$ret .= <<___;
    @{[aes64ks1i   $T4,$T3,$rnum]}
    @{[aes64ks2    $T0,$T4,$T0]}
    @{[aes64ks2    $T1,$T0,$T1]}
    add         $KEYP,$KEYP,32
___
        if ($rnum < 6) {
$ret .= <<___;
    @{[aes64ks1i   $T4,$T1,0xA]}
    @{[aes64ks2    $T2,$T4,$T2]}
    @{[aes64ks2    $T3,$T2,$T3]}
    @{[aes64im     $T4,$T0]}
___
$ret .= sd_u64_key($aligned, $T4, $KEYP, 0);
$ret .= <<___;
    @{[aes64im     $T4,$T1]}
___
$ret .= sd_u64_key($aligned, $T4, $KEYP, 8);
$ret .= <<___;
    @{[aes64im     $T4,$T2]}
___
$ret .= sd_u64_key($aligned, $T4, $KEYP, 16);
$ret .= <<___;
    @{[aes64im     $T4,$T3]}
___
$ret .= sd_u64_key($aligned, $T4, $KEYP, 24);
        } else {
$ret .= sd_u64_key($aligned, $T0, $KEYP, 0);
$ret .= sd_u64_key($aligned, $T1, $KEYP, 8);
    # last two one dropped
        }
        $rnum++;
    }
    return $ret;
}

################################################################################
# void rv64i_zknd_set_decrypt_key(const unsigned char *userKey, const int bits,
#   AES_KEY *key)
################################################################################
$code .= <<___;
.text
.balign 16
.globl rv64i_zknd_set_decrypt_key
.type   rv64i_zknd_set_decrypt_key,\@function
rv64i_zknd_set_decrypt_key:
___
$code .= save_regs();
$code .= AES_set_common("zknd_set", \&ke128dec, \&ke192dec, \&ke256dec);
$code .= load_regs();
$code .= <<___;
    ret
___

print $code;
close STDOUT or die "error closing STDOUT: $!";
