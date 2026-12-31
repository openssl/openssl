#! /usr/bin/env perl
# Copyright 2025-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use OpenSSL::Test qw/:DEFAULT srctop_dir srctop_file result_dir/;
use OpenSSL::Test::Utils;
use File::Temp qw(tempfile);
use File::Path 2.00 qw(rmtree mkpath);

setup("test_memfail");

#
# Don't run this test if allocfail-tests isn't enabled, it won't work
#
plan skip_all => "$test_name requires allocfail-tests to be enabled"
    if disabled("allocfail-tests");

#
# We need to know how many mallocs we plan to fail, so run the test in count mode
# To tell us how many mallocs it executes
# We capture the result of the test into countinfo.txt
# and parse that to figure out what our values are
#
my $resultdir = result_dir();

$ENV{OPENSSL_TEST_MFAIL_DISABLE} = "1";

run(test(["load_key_certs_crls_memfail", "count", srctop_file("test", "certs", "servercert.pem")], stderr => "$resultdir/load_key_certs_crls_countinfo.txt"));

sub get_count_info {
    my ($infile) = @_;
    my ($skipcount, $malloccount) = (0, 0);

    open my $handle, '<', "$infile" or return (0, 0);
    chomp(my @lines = <$handle>);
    close $handle;

    # Match the test program output: "skip: <number> count <number>"
    # Stderr may be captured with a "# " prefix per line (TAP-style).
    foreach (@lines) {
        if (/\bskip:\s*(\d+)\s+count\s+(\d+)/) {
            $skipcount = $1;
            $malloccount = $2;
            last;
        }
    }
    return ($skipcount, $malloccount);
}

my ($load_key_certs_crls_skipcount, $load_key_certs_crls_malloccount) = get_count_info("$resultdir/load_key_certs_crls_countinfo.txt");

my $total_malloccount = $load_key_certs_crls_malloccount;
plan skip_all => "could not get malloc counts (one or more count runs failed or output format changed)"
    if $total_malloccount == 0;

#
# Now we can plan our tests.  We plan to run malloccount iterations of this
# test
#
plan tests => $total_malloccount + 1;

sub run_memfail_test {
    my $skipcount = $_[0];
    my @mallocseq = (0..$_[1] - 1);
    my @cmd = $_[2];

    for my $idx (@mallocseq) {
        #
        # We need to setup our openssl malloc failures env var to fail the target malloc
        # the format of this string is a series of A@B;C@D tuples where A,C are the number
        # of mallocs to consider, and B,D are the likelihood that they should fail.
        # We always skip the first "skip" allocations, then iteratively guarantee that
        # next <idx> mallocs pass, followed by the next single malloc failing, with the remainder
        # passing
        #
        $ENV{OPENSSL_MALLOC_FAILURES} = "$skipcount\@0;$idx\@0;1\@100;0\@0";
        ok(run(test(@cmd))) || \
            print STDERR "# OPENSSL_MALLOC_FAILURES=$ENV{OPENSSL_MALLOC_FAILURES}\n";
    }
}

#
# The handshake in a new library context is only sampled when test_sslapi
# runs it, so run it here with a failure injected at every allocation. A
# count above the number of allocations makes the sampled test exhaustive.
# This has to run before OPENSSL_MALLOC_FAILURES gets set below.
#
SKIP: {
    skip "No usable TLSv1.3 or TLSv1.2 in this OpenSSL build", 1
        if disabled("tls1_2")
           && (disabled("tls1_3") || (disabled("ec") && disabled("dh")));

    local $ENV{OPENSSL_TEST_MFAIL_DISABLE} = "0";
    local $ENV{OPENSSL_TEST_MFAIL_COUNT} = "1000000";
    (undef, my $tmpfilename) = tempfile();

    ok(run(test(["sslapitest", "-test", "test_ssl_new_libctx_mfail",
                 srctop_dir("test", "certs"),
                 srctop_file("test", "recipes", "90-test_sslapi_data",
                             "passwd.txt"), $tmpfilename, "default",
                 srctop_file("test", "default.cnf"),
                 srctop_file("test",
                             "recipes",
                             "90-test_sslapi_data",
                             "dhparams.pem"),
                 srctop_dir("test",
                            "recipes",
                            "90-test_sslapi_data")])),
       "running the new library context handshake at every allocation");

    unlink $tmpfilename;
}

run_memfail_test($load_key_certs_crls_skipcount, $load_key_certs_crls_malloccount, ["load_key_certs_crls_memfail", "run", srctop_file("test", "certs", "servercert.pem")]);
