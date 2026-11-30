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

# Regression test for issue #29492.
subtest "S/MIME binary signing and verification" => sub {
    plan tests => 11;

    my $input = srctop_file("test", "smcont.bin");
    my $signer = srctop_file("test", "smime-certs", "smrsa1.pem");
    my $root = srctop_file("test", "smime-certs", "smroot.pem");
    my $signed = "smime-binary.signed";
    my $verified = "smime-binary.verified";

    ok(run(app(["openssl", "smime", "-sign", "-binary",
                "-in", $input, "-signer", $signer,
                "-out", $signed])),
       "Sign binary content");

    ok(run(app(["openssl", "smime", "-verify", "-binary",
                "-in", $signed, "-CAfile", $root,
                "-out", $verified])),
       "Verify binary content");

    is(compare($input, $verified), 0,
       "Preserve binary content exactly");

    ok(run(app(["openssl", "smime", "-sign",
                "-in", $input, "-signer", $signer,
                "-out", $signed])),
       "Sign without binary mode");

    ok(run(app(["openssl", "smime", "-verify",
                "-in", $signed, "-CAfile", $root,
                "-out", $verified])),
       "Verify without binary mode");

    is(compare($input, $verified), 1,
       "Non-binary content is canonicalized");

    ok(run(app(["openssl", "smime", "-sign", "-binary",
                "-in", $input, "-signer", $signer,
                "-out", $signed])),
       "Sign binary content with default MIME line endings");

    ok(!run(app(["openssl", "smime", "-verify", "-binary",
                 "-crlfeol", "-in", $signed,
                 "-CAfile", $root, "-out", $verified])),
       "Reject incorrect MIME line-ending option");

    ok(run(app(["openssl", "smime", "-sign", "-binary",
                "-crlfeol", "-in", $input,
                "-signer", $signer, "-out", $signed])),
       "Sign binary content with CRLF MIME line endings");

    ok(run(app(["openssl", "smime", "-verify", "-binary",
                "-crlfeol", "-in", $signed,
                "-CAfile", $root, "-out", $verified])),
       "Verify binary content with CRLF MIME line endings");

    is(compare($input, $verified), 0,
       "Preserve binary content with CRLF MIME line endings");
};
