#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use IPC::Open3;
use OpenSSL::Test qw/:DEFAULT srctop_file bldtop_file/;
use OpenSSL::Test::Utils;

# s_server presents a turducken certificate: a classical outer certificate,
# issued by a classical intermediate and root, that embeds alternates issued
# by an ML-DSA intermediate and root, and in some cases by an untrusted
# ML-DSA intermediate whose root is never trusted.  It sends both
# intermediates, and the untrusted one where it is used.  s_client verifies it through whichever
# root it trusts.

my $test_name = "test_turducken_client_server";
setup($test_name);

plan skip_all => "$test_name requires EC cryptography"
    if disabled("ec");
plan skip_all => "$test_name requires ML-DSA"
    if disabled("ml-dsa");
plan skip_all => "$test_name requires sock enabled"
    if disabled("sock");
plan skip_all => "$test_name requires TLSv1.3 enabled"
    if disabled("tls1_3");
plan skip_all => "$test_name is not available Windows or VMS"
    if $^O =~ /^(VMS|MSWin32|msys)$/;

my $shlib_wrap = bldtop_file("util", "shlib_wrap.sh");
my $apps_openssl = bldtop_file("apps", "openssl");

sub cert { return srctop_file("test", "certs", "turducken-chain-$_[0].pem"); }

my $classical_root = "Turducken Classical Root";
my $mldsa_root = "Turducken ML-DSA Root";

# Trust anchors for s_client: the classical root, the ML-DSA root, both, or
# an unrelated root.
my $both_roots = "turducken-chain-roots.pem";
open(my $fh, ">", $both_roots) or die "Cannot write $both_roots: $!";
foreach my $f (cert("root"), cert("mldsa-root")) {
    open(my $in, "<", $f) or die "Cannot read $f: $!";
    print {$fh} <$in>;
    close($in);
}
close($fh);
my %trust = (
    classical => cert("root"),
    mldsa => cert("mldsa-root"),
    both => $both_roots,
    neither => srctop_file("test", "certs", "rootcert.pem"),
);

# Each test: the server certificate, its chain, what s_client trusts, and the
# root the verified chain ends at, or undef if verification fails.
my @tests = (
    [ "cert", "intermediates", "classical", $classical_root ],
    [ "cert", "intermediates", "mldsa", $mldsa_root ],
    [ "cert", "intermediates", "both", $mldsa_root ],
    [ "cert", "intermediates", "neither", undef ],
    [ "untrusted-first-cert", "intermediates-untrusted", "mldsa", $mldsa_root ],
    [ "good-first-cert", "intermediates-untrusted", "mldsa", $mldsa_root ],
    [ "untrusted-only-cert", "intermediates-untrusted", "mldsa", undef ],
    [ "untrusted-only-cert", "intermediates-untrusted", "classical", $classical_root ],
);

plan tests => scalar @tests;

my $timeout = 30;

# Verify at 2027-01-01T00:00:00Z, within the validity of every certificate.
my $verify_time = "1798761600";

# Returns the output of s_client, with its stderr, for one handshake.
sub handshake {
    my ($leaf, $chain, $trusted) = @_;
    my $output = "";
    my $s_server_pid;

    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm $timeout;

        my @s_server_cmd = ("s_server", "-accept", "0", "-naccept", "1",
                            "-cert", cert($leaf), "-key", cert("key"),
                            "-cert_chain", cert($chain), "-tls1_3");
        print("@s_server_cmd\n");
        $s_server_pid = open3(my $s_server_i, my $s_server_o, undef,
                              $shlib_wrap, $apps_openssl, @s_server_cmd);
        my $port = "0";
        while (<$s_server_o>) {
            print($_);
            if (/^ACCEPT (?:0\.0\.0\.0|\[::\]):(\d+)/) {
                $port = $1;
                last;
            }
            last unless /^Using default/;
        }
        die "s_server did not start\n" if $port eq "0";

        my @s_client_cmd = ("s_client", "-connect", "localhost:$port",
                            "-CAfile", $trusted, "-no-CApath", "-no-CAstore",
                            "-attime", $verify_time, "-verify_return_error");
        print("@s_client_cmd\n");
        local (*sc_input);
        my $s_client_pid = open3(*sc_input, my $s_client_o, undef,
                                 $shlib_wrap, $apps_openssl, @s_client_cmd);
        {
            # s_client may have exited after a failed verification.
            local $SIG{PIPE} = 'IGNORE';
            print sc_input "Q\n";
            close(sc_input);
        }
        while (<$s_client_o>) {
            print($_);
            $output .= $_;
        }
        waitpid($s_client_pid, 0);
        kill 'HUP', $s_server_pid if kill(0, $s_server_pid);
        waitpid($s_server_pid, 0);
        alarm 0;
    };
    if ($@) {
        kill 'KILL', $s_server_pid
            if defined $s_server_pid && kill(0, $s_server_pid);
        die $@ unless $@ eq "timeout\n";
        print("TIMEOUT: handshake timed out after ${timeout}s\n");
    }
    return $output;
}

foreach my $test (@tests) {
    my ($leaf, $chain, $trusted, $root) = @$test;
    my $name = "$leaf with $chain, trusting $trusted";
    my $output = handshake($leaf, $chain, $trust{$trusted});

    if (defined $root) {
        my $other = $root eq $mldsa_root ? $classical_root : $mldsa_root;
        ok($output =~ /^Verify return code: 0 \(ok\)$/m
           && $output =~ /^depth=2 .*\Q$root\E$/m
           && $output !~ /^depth=2 .*\Q$other\E$/m,
           "$name verifies through $root");
    } else {
        # A failure reports the error of the outer certificate itself.
        ok($output =~ /^verify error:num=20:/m
           && $output !~ /^Verify return code: 0 \(ok\)$/m,
           "$name fails");
    }
}
