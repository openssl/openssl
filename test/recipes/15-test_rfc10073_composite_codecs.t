#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use File::Compare qw/compare_text/;
use OpenSSL::Test qw(:DEFAULT srctop_dir bldtop_dir srctop_file data_file);
use OpenSSL::Test::Utils;

BEGIN {
    setup("test_rfc10073_composite_codecs");
}

use lib srctop_dir('Configurations');
use lib bldtop_dir('.');

my $no_ec = disabled('ec');

plan skip_all => 'ML DSA Composite signatures are not supported in this build'
    if disabled('rfc10073-composite');

# Remove EC-dependent ml dsa composites when EC is disabled
my @rfc10073_composite_pems = (
    [ "ML-DSA-44-RSA2048-PSS-SHA256", "testrfc10073composite44-rsa2048pss",
      "draft-mldsa44-rsa2048pss" ],
    [ "ML-DSA-44-ECDSA-P256-SHA256",  "testrfc10073composite44-ecdsa-p256",
      "draft-mldsa44-ecdsa-p256" ],
    [ "ML-DSA-87-ECDSA-P384-SHA512",  "testrfc10073composite87-ecdsa-p384",
      "draft-mldsa87-ecdsa-p384" ],
    [ "ML-DSA-87-RSA4096-PSS-SHA512", "testrfc10073composite87-rsa4096pss",
      "draft-mldsa87-rsa4096pss" ],
);
@rfc10073_composite_pems = grep { $_->[0] !~ /ECDSA/ } @rfc10073_composite_pems if $no_ec;

# 1 require_ok
# + N x (2 tconversion subtests + 2 text checks x 2 tests + 2 draft checks x 2 tests)
plan tests => 1 + @rfc10073_composite_pems * 10;

require_ok(srctop_file('test','recipes','tconversion.pl'));

foreach my $entry (@rfc10073_composite_pems) {
    my ($alg, $base, $draft) = @$entry;

    subtest "$alg conversions -- pkcs8" => sub {
        tconversion(-type   => "pkey",
                    -in     => data_file("${base}.pem"),
                    -args   => ["pkey"],
                    -prefix => "${base}-pkcs8");
    };

    subtest "$alg conversions -- pub" => sub {
        tconversion(-type   => "pkey",
                    -in     => data_file("${base}pub.pem"),
                    -args   => ["pkey", "-pubin", "-pubout"],
                    -prefix => "${base}-pub");
    };

    # Check text encoding of the draft keys
    foreach my $form (["private", "priv"], ["public", "pub"]) {
        my ($kind, $suffix) = @$form;
        my $out = "${draft}-${suffix}.out.txt";
        my @pubin = $suffix eq "pub" ? ("-pubin") : ();

        ok(run(app(['openssl', 'pkey', @pubin,
                    '-in', data_file("${draft}-${suffix}.pem"),
                    '-noout', '-text', '-out', $out])),
           "text form $kind key: $alg");
        ok(!compare_text(data_file("${draft}-${suffix}.txt"), $out),
           "text form $kind key matches reference: $alg");
    }

    # The draft's own PKCS#8 and SPKI encodings, from its test vectors.
    my $derived_pub = "${draft}-derived-pub.pem";
    ok(run(app(['openssl', 'pkey', '-in', data_file("${draft}-priv.pem"),
                '-pubout', '-out', $derived_pub])),
       "draft private key loads and yields a public key: $alg");
    ok(!compare_text(data_file("${draft}-pub.pem"), $derived_pub),
       "draft public key matches the one derived from its private key: $alg");

    my $reenc_priv = "${draft}-reenc-priv.pem";
    ok(run(app(['openssl', 'pkey', '-in', data_file("${draft}-priv.pem"),
                '-out', $reenc_priv])),
       "draft private key re-encodes: $alg");
    ok(!compare_text(data_file("${draft}-priv.pem"), $reenc_priv),
       "draft private key re-encodes to identical PKCS#8: $alg");
}
