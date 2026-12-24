#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT srctop_file app_fails/;
use OpenSSL::Test::Utils;

setup("test_turducken");

plan skip_all => "RSA is not supported by this OpenSSL build"
    if disabled("rsa");

plan tests => 15;

my $in = cert_file("ee-cert");
my $ca = cert_file("ca-cert");
my @required = (
    [ "-in", $in ],
    [ "-CA", $ca ],
    [ "-CAkey", cert_file("ca-key") ],
    [ "-alt_CA", cert_file("root-cert") ],
    [ "-alt_CAkey", cert_file("root-key") ]
);

sub cert_file {
    return srctop_file("test", "certs", shift . ".pem");
}

# The output of the x509 command for a certificate, as a single string.
sub x509_output {
    my ($cert, @args) = @_;

    return join("", run(app(["openssl", "x509", "-in", $cert, "-noout", @args]),
                        capture => 1));
}

# The DER encoding of a certificate.
sub cert_der {
    my $cert = shift;
    my $file = "turducken.der";

    run(app(["openssl", "x509", "-in", $cert, "-outform", "DER",
             "-out", $file])) or return "";
    open(my $fh, "<:raw", $file) or return "";
    local $/;
    my $der = <$fh>;
    close($fh);
    return $der;
}

# Embed an alternate certificate signed by $alt_ca, whose subject common name
# is $alt_name, and check the outer certificate.
sub test_embed {
    my ($desc, $alt_ca, $alt_key, $alt_name) = @_;
    my $out = "turducken-$alt_ca.pem";
    my $exts = "basicConstraints,extendedKeyUsage,subjectAltName,"
        . "subjectKeyIdentifier";

    ok(run(app(["openssl", "turducken", "-in", $in,
                "-CA", $ca, "-CAkey", cert_file("ca-key"),
                "-alt_CA", cert_file($alt_ca),
                "-alt_CAkey", cert_file($alt_key), "-out", $out])),
       "$desc: embed the alternate");
    ok(run(app(["openssl", "verify", "-partial_chain", "-trusted", $ca, $out])),
       "$desc: outer certificate verifies against the classical issuer");

    my $identity = x509_output($in, "-subject", "-dates", "-pubkey");
    ok($identity ne "" && x509_output($out, "-subject", "-dates", "-pubkey")
           eq $identity,
       "$desc: subject, validity and public key match the input");

    my $extensions = x509_output($in, "-ext", $exts);
    ok($extensions ne "" && x509_output($out, "-ext", $exts) eq $extensions,
       "$desc: shared extensions match the input");

    # The embedded SCT extension OID, then an alternate_issuer_info entry
    # (type 0x3ea8, two-byte length, SEQUENCE) that names the alternate issuer.
    ok(cert_der($out) =~ /\x06\x0a\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x02
                          .{1,32}?\x3e\xa8..\x30.*?\Q$alt_name\E/sx,
       "$desc: alternate_issuer_info entry names the alternate issuer");
}

test_embed("RSA alternate", "root-cert", "root-key", "Root CA");

SKIP: {
    skip "ML-DSA is not supported by this OpenSSL build", 5
        if disabled("ml-dsa");

    test_embed("ML-DSA alternate", "root-ml-dsa-44-cert",
               "root-ml-dsa-44-key", "Root ml-dsa-44");
}

# Every input is required.
foreach my $i (0 .. $#required) {
    my @args = map { @{$required[$_]} } grep { $_ != $i } 0 .. $#required;

    app_fails("turducken", "missing $required[$i][0] is rejected", undef,
              @args);
}
