#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT srctop_dir srctop_file bldtop_dir);
use OpenSSL::Test::Utils;

BEGIN {
    setup("test_ml_kem_composite_kem");
}

use lib srctop_dir('Configurations');
use lib bldtop_dir('.');

my $no_fips = disabled('fips') || ($ENV{NO_FIPS} // 0);

plan skip_all => 'Composite ML-KEM is not supported in this build'
    if disabled('ml-kem-composite');

plan tests => 2;

ok(run(test(["ml_kem_composite_test"])), "running ml_kem_composite_test");

SKIP: {
    skip "Skipping FIPS tests", 1 if $no_fips;

    # Composite ML-KEM was added to the FIPS provider in OpenSSL 4.2
    run(test(["fips_version_test", "-config", srctop_file("test", "fips-and-base.cnf"), ">=4.2.0"]),
        capture => 1, statusvar => \my $exit);
    skip "FIPS provider version is too old for composite ML-KEM", 1 if !$exit;

    ok(run(test(["ml_kem_composite_test", "-config",
                 srctop_file("test", "fips-and-base.cnf")])),
       "running ml_kem_composite_test with FIPS");
}
