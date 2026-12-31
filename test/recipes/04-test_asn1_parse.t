#! /usr/bin/env perl
# Copyright 2023-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use OpenSSL::Test qw(:DEFAULT srctop_file slurp_file);
use OpenSSL::Test::Utils;

setup("test_asn1_parse");

plan tests => 12;

$ENV{OPENSSL_CONF} = srctop_file("test", "test_asn1_parse.cnf");

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:1.2.3.4.1']))));

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:1.2.3.4.2']))));

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:1.2.3.4.3']))));

ok(run(app(([ 'openssl', 'asn1parse',
              '-genconf', srctop_file("test", "test_asn1_genconf.cnf")]))));

sub parse_hex {
    my ($hex, $status) = @_;

    open my $fh, '>:raw', 'eoc.der' or die "Cannot open eoc.der: $!";
    print $fh pack("H*", $hex);
    close $fh or die "Cannot close eoc.der: $!";
    return join('', run(app(['openssl', 'asn1parse', '-inform', 'DER',
                             '-in', 'eoc.der'], stderr => 'eoc.err'),
                        capture => 1, statusvar => $status));
}

my $success;
for my $case (['3015300f30800101FF0101000C0574686572650C024869', 'missing eoc'],
              ['30080101FF0000010100', 'unexpected eoc']) {
    my ($hex, $reason) = @$case;
    my $out = parse_hex($hex, \$success);

    ok(!$success, "Reject $reason");
    like($out, qr/Error in encoding/, "Report $reason in the dump");
    SKIP: {
        skip "Error strings disabled", 1
            if disabled("err") || disabled("autoerrinit");
        like(slurp_file('eoc.err'), qr/$reason/, "Error reason for $reason");
    }
}

# The EOC ends only the indefinite-length sequence. Its sibling is a NULL.
my $out = parse_hex('300b308030030101ff00000500', \$success);
ok($success, "Accept mixed definite and indefinite lengths");
like($out, qr/EOC.*\n.*d=1 .*NULL/, "Continue after the nested EOC");
