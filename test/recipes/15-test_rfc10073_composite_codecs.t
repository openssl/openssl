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
use MIME::Base64 qw(decode_base64);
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
    [ "ML-DSA-65-ECDSA-P384-SHA512",  "testrfc10073composite65-ecdsa-p384",
      "draft-mldsa65-ecdsa-p384" ],
    [ "ML-DSA-87-ECDSA-P384-SHA512",  "testrfc10073composite87-ecdsa-p384",
      "draft-mldsa87-ecdsa-p384" ],
    [ "ML-DSA-87-RSA4096-PSS-SHA512", "testrfc10073composite87-rsa4096pss",
      "draft-mldsa87-rsa4096pss" ],
    [ "ML-DSA-87-ECDSA-P521-SHA512",  "testrfc10073composite87-ecdsa-p521",
      "draft-mldsa87-ecdsa-p521" ],
);
@rfc10073_composite_pems = grep { $_->[0] !~ /ECDSA/ } @rfc10073_composite_pems if $no_ec;

# 1 require_ok
# + N x (2 tconversion subtests + 2 text checks x 2 tests + 2 draft checks x 2 tests
#        + 2 strict DER subtests)
plan tests => 1 + @rfc10073_composite_pems * 12;

require_ok(srctop_file('test','recipes','tconversion.pl'));

# Helpers to rebuild the draft vectors with non-canonical encodings.
sub pem2der {
    my $text = do { local (@ARGV, $/) = ($_[0]); <> };
    $text =~ s/-----[^-]+-----//g;
    return decode_base64($text);
}

sub der_len {
    my $n = shift;
    return pack("C", $n) if $n < 0x80;
    return pack("CC", 0x81, $n) if $n < 0x100;
    return pack("Cn", 0x82, $n);
}

sub der_tlv {
    my ($tag, $content) = @_;
    return pack("C", $tag) . der_len(length $content) . $content;
}

# Returns (tag, header length, content length) of the TLV at $off.
sub der_parse {
    my ($der, $off) = @_;
    my $tag = ord(substr($der, $off, 1));
    my $b = ord(substr($der, $off + 1, 1));
    return ($tag, 2, $b) if $b < 0x80;
    my $nb = $b & 0x7f;
    my $len = 0;
    $len = $len * 256 + ord(substr($der, $off + 2 + $_, 1)) for 0 .. $nb - 1;
    return ($tag, 2 + $nb, $len);
}

sub write_file {
    my ($name, $data) = @_;
    open(my $fh, '>:raw', $name) or die "$name: $!";
    print $fh $data;
    close($fh);
    return $name;
}

# Splits an SPKI into its AlgorithmIdentifier TLV and BIT STRING content.
sub split_spki {
    my $der = shift;
    my (undef, $h0) = der_parse($der, 0);
    my (undef, $h1, $l1) = der_parse($der, $h0);
    my $algid = substr($der, $h0, $h1 + $l1);
    my (undef, $h2, $l2) = der_parse($der, $h0 + $h1 + $l1);
    return ($algid, substr($der, $h0 + $h1 + $l1 + $h2 + 1, $l2 - 1));
}

sub build_spki {
    my ($algid, $key) = @_;
    return der_tlv(0x30, $algid . der_tlv(0x03, "\x00" . $key));
}

# Splits a PKCS#8 into its AlgorithmIdentifier TLV and privateKey content.
sub split_pkcs8 {
    my $der = shift;
    my (undef, $h0) = der_parse($der, 0);
    my $off = $h0 + 3;    # version INTEGER 0
    my (undef, $h1, $l1) = der_parse($der, $off);
    my $algid = substr($der, $off, $h1 + $l1);
    my (undef, $h2, $l2) = der_parse($der, $off + $h1 + $l1);
    return ($algid, substr($der, $off + $h1 + $l1 + $h2, $l2));
}

sub build_pkcs8 {
    my ($algid, $priv) = @_;
    return der_tlv(0x30, "\x02\x01\x00" . $algid . der_tlv(0x04, $priv));
}

# Re-encodes a SEQUENCE with a four byte, zero padded length (valid BER only).
sub nonminimal_seq {
    my $seq = shift;
    my ($tag, $h, $len) = der_parse($seq, 0);
    return pack("C", $tag) . "\x84\x00\x00" . pack("n", $len)
        . substr($seq, $h);
}

foreach my $entry (@rfc10073_composite_pems) {
    my ($alg, $base, $draft) = @$entry;
    my $is_ec = $alg =~ /ECDSA/;
    my %mldsa_pk_lens = ("ML-DSA-44" => 1312, "ML-DSA-65" => 1952,
                         "ML-DSA-87" => 2592);
    my ($mldsa_level) = $alg =~ /^(ML-DSA-\d+)/;
    my $mldsa_pk_len = $mldsa_pk_lens{$mldsa_level};
    my $mldsa_seed_len = 32;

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

    # Only the canonical DER encoding is accepted. Each subtest first checks
    # that a rebuilt but unmodified vector loads, then that variants fail.
    subtest "$alg strict DER -- public key" => sub {
        my ($algid, $key) = split_spki(pem2der(data_file("${draft}-pub.pem")));
        my $classic = substr($key, $mldsa_pk_len);
        my %cases = (
            "unmodified (control)" => $key,
            "trailing byte after classic key" => $key . "\x00",
        );
        if ($is_ec) {
            # compressed point 0x02|0x03 || x, instead of 0x04 || x || y
            my $half = (length($classic) - 1) / 2;
            $cases{"compressed EC point"} = substr($key, 0, $mldsa_pk_len)
                . pack("C", 2 + (ord(substr($classic, -1)) & 1))
                . substr($classic, 1, $half);
        }
        plan tests => scalar keys %cases;
        my $i = 0;
        foreach my $name (sort keys %cases) {
            my $f = write_file("${draft}-strict-pub-" . $i++ . ".der",
                               build_spki($algid, $cases{$name}));
            my $ok = run(app(['openssl', 'pkey', '-pubin', '-inform', 'DER',
                              '-in', $f, '-noout']));
            ok($name =~ /control/ ? $ok : !$ok, "public key $name");
        }
    };

    subtest "$alg strict DER -- private key" => sub {
        my ($algid, $priv) =
            split_pkcs8(pem2der(data_file("${draft}-priv.pem")));
        my $seed = substr($priv, 0, $mldsa_seed_len);
        my $classic = substr($priv, $mldsa_seed_len);
        my %cases = (
            "unmodified (control)" => build_pkcs8($algid, $priv),
            "trailing byte after classic key"
                => build_pkcs8($algid, $priv . "\x00"),
            "non-minimal length in classic key"
                => build_pkcs8($algid, $seed . nonminimal_seq($classic)),
        );
        plan tests => scalar keys %cases;
        my $i = 0;
        foreach my $name (sort keys %cases) {
            my $f = write_file("${draft}-strict-priv-" . $i++ . ".der",
                               $cases{$name});
            my $ok = run(app(['openssl', 'pkey', '-inform', 'DER',
                              '-in', $f, '-noout']));
            ok($name =~ /control/ ? $ok : !$ok, "private key $name");
        }
    };
}
