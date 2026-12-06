#! /usr/bin/env perl
# Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html


use strict;
use warnings;

use OpenSSL::Test::Utils;
use OpenSSL::Test qw/:DEFAULT data_dir result_file srctop_file/;

setup("test_configutl");

my @tests = qw(escapes.cnf
leading-and-trailing-whitespace.cnf
order.cnf
variables.cnf);

push @tests, "includes.cnf" unless disabled("posix-io");

plan tests => 2 * (scalar(@tests)) + 1;

require_ok(srctop_file('test', 'recipes', 'tconversion.pl'));

delete $ENV{OPENSSL_CONF_INCLUDE};
indir data_dir() => sub {
    foreach my $file (@tests) {
        my $out = result_file("$file.got");
        ok(run(app(["openssl", "configutl", "-config", $file,
                    "-noheader", "-out", $out])));
        is(cmp_text($out, "$file-exp.out"), 0, "$file got/expected");
        unlink $out;
    }
};
