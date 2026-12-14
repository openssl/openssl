#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Generate evp_test cases from the FIPS rules tables in test/fips-rules and
# run them against the FIPS provider.
#
# The cases are generated here, on every run, by
# OpenSSL::FIPSRules::generate_tests() (util/perl/OpenSSL/FIPSRules.pm),
# and written to test-runs/test_fips_rules/<table>.txt in the build
# directory, where they can be read or rerun with evp_test.  The keys come
# from test/fips-rules/keys; util/mk-fips-rules-keys.pl creates new ones.

use strict;
use warnings;

use OpenSSL::Test qw(:DEFAULT srctop_dir srctop_file result_dir result_file);
use OpenSSL::Test::Utils;
use OpenSSL::FIPSRules qw(generate_tests);

setup("test_fips_rules");

plan skip_all => "These tests need the FIPS provider"
    if disabled('fips') || ($ENV{NO_FIPS} // 0);

my @tables = qw(rsa);

plan tests => 2 * scalar(@tables);

my $run_openssl = sub { run(app([ 'openssl', @_ ])) };

foreach my $table (@tables) {
    my $cases = result_file("$table.txt");

    ok(eval {
           open my $out, '>', $cases or die "$cases: $!\n";
           generate_tests(rules => srctop_file('test', 'fips-rules', "$table.txt"),
                          keys => srctop_dir('test', 'fips-rules', 'keys'),
                          run_openssl => $run_openssl,
                          tmpdir => result_dir(),
                          out => $out);
           close $out or die "$cases: $!\n";
           1;
       }, "generating the tests for $table.txt")
        or diag($@);
    ok(run(test([ 'evp_test', '-config', srctop_file('test', 'fips-and-base.cnf'),
                  $cases ])),
       "running the tests for $table.txt with the FIPS provider");
}
