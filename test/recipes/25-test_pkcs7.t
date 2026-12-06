#! /usr/bin/env perl
# Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html


use strict;
use warnings;

use File::Spec;
use File::Compare qw/compare/;
use OpenSSL::Test qw/:DEFAULT srctop_file data_file/;

setup("test_pkcs7");

plan tests => 11;

require_ok(srctop_file('test','recipes','tconversion.pl'));

my @path = qw(test certs);
my $pemfile = "grfc.pem";
my $p7file = "grfc.p7b";
my $out = "grfc.out";

subtest 'pkcs7 conversions -- pkcs7' => sub {
    tconversion( -type => 'p7', -in => srctop_file("test", "testp7.pem"),
                 -args => ["pkcs7"] );
};
subtest 'pkcs7 conversions -- pkcs7d' => sub {
    tconversion( -type => 'p7d', -in => srctop_file("test", "pkcs7-1.pem"),
                 -args => ["pkcs7"] );
};
ok(run(app(["openssl", "crl2pkcs7", "-nocrl",
            "-certfile", srctop_file(@path, $pemfile),
            "-out", $p7file])));
ok(run(app(["openssl", "pkcs7", "-print_certs", "-quiet",
            "-in", $p7file,
            "-out", $out])));
is(cmp_text($out, data_file('grfc.out')),
    0, 'Comparing output');

my $malformed = data_file('malformed.pkcs7');
ok(run(app(["openssl", "pkcs7", "-in", $malformed])));

# Test that -print_certs prints CRLs contained in a PKCS#7 structure
my $crlp7 = "testcrl.p7";
ok(run(app(["openssl", "crl2pkcs7",
            "-in", srctop_file("test", "testcrl.pem"),
            "-out", $crlp7])),
   "create a PKCS#7 structure containing a CRL");
my @crlout = run(app(["openssl", "pkcs7", "-print_certs", "-in", $crlp7]),
                 capture => 1);
ok(grep(/Certificate Revocation List \(CRL\):/, @crlout) == 1,
   "print_certs shows the CRL contents");
ok(grep(/-----BEGIN X509 CRL-----/, @crlout) == 1,
   "print_certs outputs the CRL in PEM form");

# S/MIME sign/verify with -binary must round-trip content that would be
# altered by MIME canonicalisation (bare LF line endings, NUL bytes).
# Before the fix, apps/smime.c ignored -binary on verify, so the detached
# content was canonicalised and the digest check failed (GH #29492).
subtest 'S/MIME -binary is respected on verify' => sub {
    plan tests => 3;

    my $signer = srctop_file("test", "smime-certs", "smrsa1.pem");
    my $root = srctop_file("test", "smime-certs", "smroot.pem");
    my $content = "binary-content.bin";
    my $signed = "binary-signed.eml";
    my $recovered = "binary-recovered.bin";

    open(my $fh, '>:raw', $content) or die "cannot write $content: $!";
    print $fh "line1\nline2\n\x00\x01binary\n";
    close($fh);

    ok(run(app(["openssl", "smime", "-sign", "-binary",
                "-in", $content, "-signer", $signer, "-out", $signed])),
       "sign binary content with -binary");

    ok(run(app(["openssl", "smime", "-verify", "-binary",
                "-in", $signed, "-CAfile", $root, "-out", $recovered])),
       "verify with -binary succeeds");

    is(compare($content, $recovered), 0,
       "recovered content matches the original bytes");
};
