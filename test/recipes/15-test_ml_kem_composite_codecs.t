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
    setup("test_ml_kem_composite_codecs");
}

use lib srctop_dir('Configurations');
use lib bldtop_dir('.');

plan skip_all => 'Composite ML-KEM is not supported in this build'
    if disabled('ml-kem-composite');

my @ml_kem_composite_pems = (
    [ "ML-KEM-768-RSA2048-SHA3-256", "mlkem768-rsa2048" ],
    [ "ML-KEM-768-RSA3072-SHA3-256", "mlkem768-rsa3072" ],
    [ "ML-KEM-768-RSA4096-SHA3-256", "mlkem768-rsa4096" ],
    [ "ML-KEM-768-ECDH-P256-SHA3-256", "mlkem768-ecdh-p256" ],
    [ "ML-KEM-768-ECDH-P384-SHA3-256", "mlkem768-ecdh-p384" ],
    [ "ML-KEM-768-ECDH-brainpoolP256r1-SHA3-256", "mlkem768-ecdh-brainpoolp256r1" ],
    [ "ML-KEM-1024-RSA3072-SHA3-256", "mlkem1024-rsa3072" ],
    [ "ML-KEM-1024-ECDH-P384-SHA3-256", "mlkem1024-ecdh-p384" ],
    [ "ML-KEM-1024-ECDH-brainpoolP384r1-SHA3-256", "mlkem1024-ecdh-brainpoolp384r1" ],
    [ "ML-KEM-1024-ECDH-P521-SHA3-256", "mlkem1024-ecdh-p521" ],
);
push @ml_kem_composite_pems, (
    [ "ML-KEM-768-X25519-SHA3-256", "mlkem768-x25519" ],
    [ "ML-KEM-1024-X448-SHA3-256", "mlkem1024-x448" ],
) unless disabled('ecx');

# 1 require_ok
# + N x (2 tconversion subtests + 2 text checks x 2 tests + 2 test vector checks x 2 tests
#        + 2 strict DER subtests)
plan tests => 1 + @ml_kem_composite_pems * 12;

require_ok(srctop_file('test','recipes','tconversion.pl'));

# Helpers to rebuild the test vectors with non-canonical encodings.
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

# Returns (header length, content length) of the TLV at $off.
sub der_parse {
    my ($der, $off) = @_;
    my $b = ord(substr($der, $off + 1, 1));
    return (2, $b) if $b < 0x80;
    my $nb = $b & 0x7f;
    my $len = 0;
    $len = $len * 256 + ord(substr($der, $off + 2 + $_, 1)) for 0 .. $nb - 1;
    return (2 + $nb, $len);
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
    my ($h0) = der_parse($der, 0);
    my ($h1, $l1) = der_parse($der, $h0);
    my ($h2, $l2) = der_parse($der, $h0 + $h1 + $l1);
    return (substr($der, $h0, $h1 + $l1),
            substr($der, $h0 + $h1 + $l1 + $h2 + 1, $l2 - 1));
}

sub build_spki {
    my ($algid, $key, $unused) = @_;
    return der_tlv(0x30, $algid . der_tlv(0x03, pack("C", $unused // 0) . $key));
}

# Splits a PKCS#8 into its AlgorithmIdentifier TLV and privateKey content.
sub split_pkcs8 {
    my $der = shift;
    my ($h0) = der_parse($der, 0);
    my $off = $h0 + 3;    # version INTEGER 0
    my ($h1, $l1) = der_parse($der, $off);
    my ($h2, $l2) = der_parse($der, $off + $h1 + $l1);
    return (substr($der, $off, $h1 + $l1),
            substr($der, $off + $h1 + $l1 + $h2, $l2));
}

sub build_pkcs8 {
    my ($algid, $priv) = @_;
    return der_tlv(0x30, "\x02\x01\x00" . $algid . der_tlv(0x04, $priv));
}

# Adds NULL parameters to an AlgorithmIdentifier.
sub null_params {
    my $algid = shift;
    my ($h) = der_parse($algid, 0);
    return der_tlv(0x30, substr($algid, $h) . "\x05\x00");
}

# Re-encodes a SEQUENCE with a non-minimal length (valid BER only).
sub nonminimal_seq {
    my $seq = shift;
    my ($h, $len) = der_parse($seq, 0);
    my $l = $len < 0x100 ? pack("Cn", 0x82, $len) : pack("CCn", 0x83, 0, $len);
    return "\x30" . $l . substr($seq, $h);
}

# Loads each case, where only the control may succeed.
sub strict_der {
    my ($prefix, $args, $cases) = @_;
    my $i = 0;

    plan tests => scalar keys %$cases;
    foreach my $name (sort keys %$cases) {
        my $f = write_file("${prefix}-" . $i++ . ".der", $cases->{$name});
        my $ok = run(app(['openssl', 'pkey', @$args, '-inform', 'DER',
                          '-in', $f, '-noout']));
        ok($name =~ /control/ ? $ok : !$ok, $name);
    }
}

foreach my $entry (@ml_kem_composite_pems) {
    my ($alg, $vector) = @$entry;
    my $pub = data_file("${vector}-pub.pem");
    my $priv = data_file("${vector}-priv.pem");

    subtest "$alg conversions -- pkcs8" => sub {
        tconversion(-type => "pkey", -in => $priv, -args => ["pkey"],
                    -prefix => "${vector}-pkcs8");
    };

    subtest "$alg conversions -- pub" => sub {
        tconversion(-type => "pkey", -in => $pub,
                    -args => ["pkey", "-pubin", "-pubout"],
                    -prefix => "${vector}-pub");
    };

    foreach my $form (["private", "priv"], ["public", "pub"]) {
        my ($kind, $suffix) = @$form;
        my $out = "${vector}-${suffix}.out.txt";
        my @pubin = $suffix eq "pub" ? ("-pubin") : ();

        ok(run(app(['openssl', 'pkey', @pubin,
                    '-in', data_file("${vector}-${suffix}.pem"),
                    '-noout', '-text', '-out', $out])),
           "text form $kind key: $alg");
        ok(!compare_text(data_file("${vector}-${suffix}.txt"), $out),
           "text form $kind key matches reference: $alg");
    }

    my $derived_pub = "${vector}-derived-pub.pem";
    ok(run(app(['openssl', 'pkey', '-in', $priv, '-pubout', '-out', $derived_pub])),
       "test vector private key loads and yields a public key: $alg");
    ok(!compare_text($pub, $derived_pub),
       "test vector public key matches the one derived from its private key: $alg");

    my $reenc_priv = "${vector}-reenc-priv.pem";
    ok(run(app(['openssl', 'pkey', '-in', $priv, '-out', $reenc_priv])),
       "test vector private key re-encodes: $alg");
    ok(!compare_text($priv, $reenc_priv),
       "test vector private key re-encodes to identical PKCS#8: $alg");

    # Only the canonical DER encoding is accepted.
    subtest "$alg strict DER -- public key" => sub {
        my ($algid, $key) = split_spki(pem2der($pub));
        strict_der("${vector}-strict-pub", ["-pubin"], {
            "unmodified (control)" => build_spki($algid, $key),
            "trailing byte after classic key" => build_spki($algid, $key . "\x00"),
            "NULL algorithm parameters" => build_spki(null_params($algid), $key),
            "unused bits" => build_spki($algid, $key, 1),
        });
    };

    subtest "$alg strict DER -- private key" => sub {
        my ($algid, $key) = split_pkcs8(pem2der($priv));
        my %cases = (
            "unmodified (control)" => build_pkcs8($algid, $key),
            "trailing byte after classic key" => build_pkcs8($algid, $key . "\x00"),
            "NULL algorithm parameters" => build_pkcs8(null_params($algid), $key),
        );
        $cases{"non-minimal length in classic key"}
            = build_pkcs8($algid, substr($key, 0, 64)
                                  . nonminimal_seq(substr($key, 64)))
            if $alg =~ /RSA|ECDH/;
        strict_der("${vector}-strict-priv", [], \%cases);
    };
}
