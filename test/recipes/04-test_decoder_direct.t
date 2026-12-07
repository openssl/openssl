#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
# Licensed under the Apache License 2.0 (the "License").

use strict;
use warnings;
use OpenSSL::Test qw/:DEFAULT srctop_file/;
use OpenSSL::Test::Utils;

setup("test_decoder_direct");
my $fips = !disabled("fips") && !($ENV{NO_FIPS} // 0);
plan tests => $fips ? 2 : 1;
ok(run(test(["decoder_direct_test"])));
if ($fips) {
    ok(run(test(["decoder_direct_test", srctop_file("test", "fips-and-base.cnf")])));
}
