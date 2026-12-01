#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT srctop_file/;
use OpenSSL::Test::Utils;

setup("test_app_output");

# Every write to /dev/full fails with ENOSPC.  These outputs are smaller
# than the stdio buffer, so the failure shows only when the output is
# flushed; a command that does not check that exits 0.
plan skip_all => "/dev/full is not available on this platform"
    unless -c "/dev/full";

plan tests => 18;

my $cnf = srctop_file("test", "test.cnf");
my $key = srctop_file("test", "certs", "ee-key.pem");
my $cert = srctop_file("test", "certs", "ee-cert.pem");
my $tsr = srctop_file("test", "recipes", "80-test_tsa_data",
                      "sectigo-all-zero.tsr");

# Runs the command twice, with OUT replaced by a file and then by
# /dev/full: it must succeed the first time and fail the second.
sub output_test {
    my ($desc, $file, @args) = @_;
    my @to_file = map { $_ eq "OUT" ? $file : $_ } @args;
    my @to_full = map { $_ eq "OUT" ? "/dev/full" : $_ } @args;

    ok(run(app(["openssl", @to_file])), "$desc: writing to a file");
    ok(!run(app(["openssl", @to_full])), "$desc: writing to /dev/full");
}

output_test("genpkey -out", "key1.pem",
            "genpkey", "-algorithm", "RSA", "-out", "OUT");
output_test("genpkey -outpubkey", "pub2.pem",
            "genpkey", "-algorithm", "RSA", "-out", "key2.pem",
            "-outpubkey", "OUT");
output_test("pkey", "key3.pem", "pkey", "-in", $key, "-out", "OUT");
output_test("req -x509", "cert4.pem",
            "req", "-config", $cnf, "-new", "-x509", "-key", $key,
            "-subj", "/CN=test", "-out", "OUT");
output_test("req -keyout", "key5.pem",
            "req", "-config", $cnf, "-newkey", "rsa:2048", "-noenc",
            "-keyout", "OUT", "-subj", "/CN=test", "-out", "req5.pem");
output_test("x509", "cert6.pem", "x509", "-in", $cert, "-out", "OUT");
output_test("dgst", "dgst7.txt", "dgst", "-sha256", "-out", "OUT", $cert);

SKIP: {
    skip "ts is not supported by this OpenSSL build", 4
        if disabled("ts");

    output_test("ts -query", "query8.tsq",
                "ts", "-query", "-data", $cert, "-sha256", "-out", "OUT");
    output_test("ts -reply", "reply9.txt",
                "ts", "-reply", "-in", $tsr, "-text", "-out", "OUT");
}
