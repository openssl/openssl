#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT srctop_file);
use OpenSSL::Test::Utils;

setup("test_evp_aead");

my $no_fips = disabled('fips') || ($ENV{NO_FIPS} // 0);
my @default_config = $no_fips ? () : srctop_file("test", "default-and-fips.cnf");

plan tests => $no_fips ? 2 : 3;

ok(run(test(["evp_aead_test"])), "running evp_aead_test");
ok(run(test(["evp_aead_test", "default", @default_config])),
   "empty EVP_Cipher calls with the default provider in a separate context");
unless ($no_fips) {
    ok(run(test(["evp_aead_test", "fips", srctop_file("test", "fips-and-base.cnf")])),
       "empty EVP_Cipher calls with the FIPS provider");
}
