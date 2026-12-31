#! /usr/bin/env perl
# Copyright 2015-2020 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use Errno qw/ENOENT/;
use Socket qw/SOCK_SEQPACKET/;
use OpenSSL::Test qw/:DEFAULT/;
use OpenSSL::Test::Utils;

use constant AF_ALG => 38;  # Not provided by Socket module

my $test_name = "test_afalg";
setup($test_name);

plan skip_all => "$test_name not supported for this build"
    if disabled("afalgeng");

# bind() fails with ENOENT if skcipher or cbc(aes) is missing or restricted
sub afalg_aes_cbc_unavailable {
    # struct sockaddr_alg, see linux/if_alg.h
    my $addr = pack("S",   AF_ALG)       # __u16 salg_family
             . pack("a14", "skcipher")   # __u8  salg_type[14], NUL-padded
             . pack("L",   0)            # __u32 salg_feat
             . pack("L",   0)            # __u32 salg_mask
             . pack("a64", "cbc(aes)");  # __u8  salg_name[64], NUL-padded

    socket(my $sock, AF_ALG, SOCK_SEQPACKET, 0) or return 0;
    return !bind($sock, $addr) && $! == ENOENT;
}

plan skip_all => "AF_ALG does not provide skcipher cbc(aes)"
    if afalg_aes_cbc_unavailable();

plan tests => 1;

ok(run(test(["afalgtest"])), "running afalgtest");
