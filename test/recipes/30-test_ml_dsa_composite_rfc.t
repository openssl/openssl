#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use File::Compare qw(compare);
use MIME::Base64 qw(decode_base64);
use OpenSSL::Test qw(:DEFAULT data_file);
use OpenSSL::Test::Utils;

setup("test_ml_dsa_composite_rfc");

plan skip_all => 'ML-DSA composite signatures require EC in these RFC vectors'
    if disabled('ml-dsa-composite') || disabled('ec');

my @profiles = (
    "mldsa44-ecdsa-p256-sha256",
    "mldsa65-ecdsa-p256-sha512",
    "mldsa87-ecdsa-p384-sha512",
    "mldsa44-ed25519-sha512",
    "mldsa65-ed25519-sha512",
);
@profiles = grep { $_ !~ /ed25519/ } @profiles if disabled('ecx');

# RFC 10073 key/certificate interoperability and RFC 10082 CMS interoperability.
plan tests => scalar(@profiles) + (disabled('cms') ? 0 : 1);

# Read one DER element, returning its tag, content, and end offset.
sub der_element {
    my ($der, $pos) = @_;
    my $tag = ord(substr($der, $pos++, 1));
    my $len = ord(substr($der, $pos++, 1));
    if ($len & 0x80) {
        my $n = $len & 0x7f;
        $len = 0;
        while ($n--) {
            $len = ($len << 8) | ord(substr($der, $pos++, 1));
        }
    }
    return ($tag, substr($der, $pos, $len), $pos + $len);
}

sub der_wrap {
    my ($tag, $body) = @_;
    my $len = length($body);
    my $encoded_len = "";
    if ($len < 128) {
        $encoded_len = chr($len);
    } else {
        while ($len) {
            $encoded_len = chr($len & 0xff) . $encoded_len;
            $len >>= 8;
        }
        $encoded_len = chr(0x80 | length($encoded_len)) . $encoded_len;
    }
    return chr($tag) . $encoded_len . $body;
}

# Re-encode the container lengths after adding forbidden NULL parameters to
# SHA-256/SHA-512 AlgorithmIdentifiers. Primitive payloads are left intact.
sub null_digest_params {
    my ($der) = @_;
    my ($tag, $body) = der_element($der, 0);
    if ($tag == 0x30 && $body =~ /^\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02[\x01\x03]$/) {
        return der_wrap($tag, $body . "\x05\x00");
    }
    if ($tag & 0x20) {
        my ($pos, $result) = (0, "");
        while ($pos < length($body)) {
            my (undef, undef, $end) = der_element($body, $pos);
            $result .= null_digest_params(substr($body, $pos, $end - $pos));
            $pos = $end;
        }
        $body = $result;
    }
    return der_wrap($tag, $body);
}

foreach my $profile (@profiles) {
    subtest $profile => sub {
        plan tests => 9 + (disabled('cms') ? 0 : 12);
        my $key = data_file("$profile-key.pem");
        my $cert = data_file("$profile-cert.pem");
        my $message = data_file("message.bin");

        ok(run(app(["openssl", "verify", "-check_ss_sig", "-no_check_time",
                    "-CAfile", $cert, $cert])),
           "verify the RFC 10073 self-signed certificate");
        ok(run(app(["openssl", "x509", "-in", $cert, "-pubkey", "-noout",
                    "-out", "cert-pub.pem"])), "extract the published public key");
        ok(run(app(["openssl", "pkey", "-in", $key, "-pubout",
                    "-out", "derived-pub.pem"])), "derive public key from PKCS#8");
        is(compare("cert-pub.pem", "derived-pub.pem"), 0,
           "derived key matches published certificate");
        ok(run(app(["openssl", "pkey", "-in", $key, "-aes-256-cbc",
                    "-passout", "pass:test", "-out", "encrypted-key.pem"])),
           "encode encrypted PKCS#8");
        ok(run(app(["openssl", "pkey", "-in", "encrypted-key.pem",
                    "-passin", "pass:test", "-pubout", "-out", "decoded-pub.pem"])),
           "decode encrypted PKCS#8");
        is(compare("cert-pub.pem", "decoded-pub.pem"), 0,
           "encrypted key round trip preserves public key");
        ok(run(app(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", $key,
                    "-in", $message, "-out", "message.sig"]))
           && run(app(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                       "-inkey", "cert-pub.pem", "-in", $message,
                       "-sigfile", "message.sig"])),
           "sign with published private key and verify with published public key");

        open(my $key_fh, '<', $key) or die $!;
        my $pem = do { local $/; <$key_fh> };
        close($key_fh);
        $pem =~ s/-----[^\n]+-----//g;
        my (undef, $p8) = der_element(decode_base64($pem), 0);
        my (undef, undef, $version_end) = der_element($p8, 0);
        my (undef, $alg_body, $alg_end) = der_element($p8, $version_end);
        my $bad_p8 = der_wrap(0x30, substr($p8, 0, $version_end)
                             . der_wrap(0x30, $alg_body . "\x05\x00")
                             . substr($p8, $alg_end));
        open(my $bad_fh, '>:raw', "null-params-key.der") or die $!;
        print $bad_fh $bad_p8;
        close($bad_fh);
        ok(!run(app(["openssl", "pkey", "-inform", "DER",
                     "-in", "null-params-key.der", "-noout"])),
           "reject PKCS#8 with NULL composite parameters");

        unless (disabled('cms')) {
            foreach my $noattr (0, 1) {
                my @args = $noattr ? ("-noattr") : ();
                ok(run(app(["openssl", "cms", "-sign", "-binary", "-nodetach",
                            "-in", $message, "-signer", $cert, "-inkey", $key,
                            "-outform", "DER", "-out", "signed.der", @args])),
                   "create CMS (noattr=$noattr)");
                ok(run(app(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                            "-in", "signed.der", "-CAfile", $cert,
                            "-no_check_time", "-out", "verified.bin"])),
                   "verify CMS (noattr=$noattr)");
                is(compare($message, "verified.bin"), 0, "CMS content matches");

                # All SHA-2 AlgorithmIdentifier OIDs have the same DER length.
                # Alter the CMS digest without changing the signature algorithm.
                open(my $fh, '<:raw', "signed.der") or die $!;
                my $der = do { local $/; <$fh> };
                close($fh);
                $der =~ s/\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02[\x01\x03]/
                          "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02"/gex;
                open($fh, '>:raw', "wrong-digest.der") or die $!;
                print $fh $der;
                close($fh);
                ok(!run(app(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                             "-in", "wrong-digest.der", "-noverify",
                             "-out", "rejected.bin"])),
                   "reject CMS digest not bound to the composite algorithm");

                open($fh, '<:raw', "signed.der") or die $!;
                $der = do { local $/; <$fh> };
                close($fh);
                open($fh, '>:raw', "null-digest-params.der") or die $!;
                print $fh null_digest_params($der);
                close($fh);
                ok(!run(app(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                             "-in", "null-digest-params.der", "-noverify",
                             "-out", "rejected.bin"])),
                   "reject CMS with NULL digest parameters");

                # NULL digest parameters are forbidden by RFC 10082 section 3.4.
                # Use asn1parse to check the generated encoding without modifying it.
                my @text = run(app(["openssl", "asn1parse", "-inform", "DER",
                                    "-in", "signed.der"]), capture => 1);
                my $text = join('', @text);
                unlike($text, qr/OBJECT\s+:sha(?:256|512)\n[^\n]*NULL/,
                       "CMS digest parameters are absent");
            }
        }
    };
}

unless (disabled('cms')) {
    ok(run(app(["openssl", "cms", "-verify", "-binary", "-inform", "DER",
                "-in", data_file("rfc10082-signed-data.der"),
                "-certfile", data_file("mldsa65-ecdsa-p256-sha512-cert.pem"),
                "-CAfile", data_file("mldsa65-ecdsa-p256-sha512-cert.pem"),
                "-no_check_time", "-out", "rfc10082-content.bin"])),
       "verify the published RFC 10082 Appendix B SignedData");
}
