#! /usr/bin/env perl
# Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html


use strict;
use warnings;

use POSIX;
use File::Spec::Functions qw/devnull catfile/;
use File::Basename;
use File::Copy;
use File::Compare qw/compare/;
use OpenSSL::Test qw/:DEFAULT with pipe srctop_dir srctop_file data_file/;
use OpenSSL::Test::Utils;

setup("test_ocsp");

plan skip_all => "OCSP is not supported by this OpenSSL build"
    if disabled("ocsp");

my $ocspdir=srctop_dir("test", "ocsp-tests");
# 17 December 2012 so we don't get certificate expiry errors.
my @check_time=("-attime", "1355875200");

sub test_ocsp {
    my $title = shift;
    my $inputfile = shift;
    my $CAfile = shift;
    my $untrusted = shift;
    if ($untrusted eq "") {
        $untrusted = $CAfile;
    }
    my $expected_exit = shift;
    my $nochecks = shift;
    my $opt_untrusted = shift // "-verify_other";
    my $certfile = shift;
    my $outputfile = basename($inputfile, '.ors') . '.dat';
    my %appopts = defined($certfile)
        ? (stdout => "$outputfile.out", stderr => "$outputfile.err") : ();

    run(app(["openssl", "base64", "-d",
             "-in", catfile($ocspdir,$inputfile),
             "-out", $outputfile]));
    my @certopt = ($opt_untrusted, catfile($ocspdir, $untrusted));
    my @requestopt = defined($certfile)
        ? ("-issuer", catfile($ocspdir, $CAfile),
           "-cert", catfile($ocspdir, $certfile), "-no_nonce")
        : ();
    with({ exit_checker => sub { return shift == $expected_exit; } },
         sub { ok(run(app(["openssl", "ocsp", "-respin", $outputfile,
                           @requestopt,
                           "-partial_chain", @check_time,
                           "-CAfile", catfile($ocspdir, $CAfile),
                           @certopt,
                           "-no-CApath", "-no-CAstore",
                           $nochecks ? "-no_cert_checks" : ()], %appopts)),
                  $title); });

    return unless defined($certfile);
    my $output = '';
    foreach my $suffix (qw(out err)) {
        open my $fh, '<', "$outputfile.$suffix"
            or die "Cannot open $outputfile.$suffix: $!";
        $output .= join('', <$fh>);
    }
    return $output;
}

plan tests => 18;

subtest "=== VALID OCSP RESPONSES ===" => sub {
    plan tests => 7;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "ND1.ors", "ND1_Issuer_ICA.pem", "", 0, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "ND2.ors", "ND2_Issuer_Root.pem", "", 0, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "ND3.ors", "ND3_Issuer_Root.pem", "", 0, 0);
    test_ocsp("NON-DELEGATED; 3-level CA hierarchy",
              "ND1.ors", "ND1_Cross_Root.pem", "ND1_Issuer_ICA-Cross.pem", 0, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "D1.ors", "D1_Issuer_ICA.pem", "", 0, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "D2.ors", "D2_Issuer_Root.pem", "", 0, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "D3.ors", "D3_Issuer_Root.pem", "", 0, 0);
};

subtest "=== INVALID OCSP RESPONSE TIMES ===" => sub {
    plan tests => 3;

    my $output = test_ocsp("NON-DELEGATED; expired response",
                          "ND1.ors", "ND1_Issuer_ICA.pem", "", 1, 0, undef,
                          "ND1_Cert_EE.pem");
    like($output, qr/Response verify OK/, "response signature verified");
    SKIP: {
        skip "Error strings disabled", 1
            if disabled("err") || disabled("autoerrinit");
        like($output, qr/status expired/, "response status expired");
    }
};

subtest "=== INVALID SIGNATURE on the OCSP RESPONSE ===" => sub {
    plan tests => 6;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "ISOP_ND1.ors", "ND1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "ISOP_ND2.ors", "ND2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "ISOP_ND3.ors", "ND3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "ISOP_D1.ors", "D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "ISOP_D2.ors", "D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "ISOP_D3.ors", "D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== WRONG RESPONDERID in the OCSP RESPONSE ===" => sub {
    plan tests => 6;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "WRID_ND1.ors", "ND1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "WRID_ND2.ors", "ND2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "WRID_ND3.ors", "ND3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "WRID_D1.ors", "D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "WRID_D2.ors", "D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "WRID_D3.ors", "D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== WRONG ISSUERNAMEHASH in the OCSP RESPONSE ===" => sub {
    plan tests => 6;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "WINH_ND1.ors", "ND1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "WINH_ND2.ors", "ND2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "WINH_ND3.ors", "ND3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "WINH_D1.ors", "D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "WINH_D2.ors", "D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "WINH_D3.ors", "D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== WRONG ISSUERKEYHASH in the OCSP RESPONSE ===" => sub {
    plan tests => 6;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "WIKH_ND1.ors", "ND1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "WIKH_ND2.ors", "ND2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "WIKH_ND3.ors", "ND3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "WIKH_D1.ors", "D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "WIKH_D2.ors", "D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "WIKH_D3.ors", "D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== WRONG KEY in the DELEGATED OCSP SIGNING CERTIFICATE ===" => sub {
    plan tests => 3;

    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "WKDOSC_D1.ors", "D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "WKDOSC_D2.ors", "D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "WKDOSC_D3.ors", "D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== INVALID SIGNATURE on the DELEGATED OCSP SIGNING CERTIFICATE ===" => sub {
    plan tests => 6;

    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "ISDOSC_D1.ors", "D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "ISDOSC_D2.ors", "D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "ISDOSC_D3.ors", "D3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "ISDOSC_D1.ors", "D1_Issuer_ICA.pem", "", 1, 1);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "ISDOSC_D2.ors", "D2_Issuer_Root.pem", "", 1, 1);
    test_ocsp("DELEGATED; Root CA -> EE",
              "ISDOSC_D3.ors", "D3_Issuer_Root.pem", "", 1, 1);
};

subtest "=== WRONG SUBJECT NAME in the ISSUER CERTIFICATE ===" => sub {
    plan tests => 6;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "ND1.ors", "WSNIC_ND1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "ND2.ors", "WSNIC_ND2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "ND3.ors", "WSNIC_ND3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "D1.ors", "WSNIC_D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "D2.ors", "WSNIC_D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "D3.ors", "WSNIC_D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== WRONG KEY in the ISSUER CERTIFICATE ===" => sub {
    plan tests => 6;

    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "ND1.ors", "WKIC_ND1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "ND2.ors", "WKIC_ND2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "ND3.ors", "WKIC_ND3_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "D1.ors", "WKIC_D1_Issuer_ICA.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "D2.ors", "WKIC_D2_Issuer_Root.pem", "", 1, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "D3.ors", "WKIC_D3_Issuer_Root.pem", "", 1, 0);
};

subtest "=== INVALID SIGNATURE on the ISSUER CERTIFICATE ===" => sub {
    plan tests => 6;

    # Expect success, because we're explicitly trusting the issuer certificate.
    test_ocsp("NON-DELEGATED; Intermediate CA -> EE",
              "ND1.ors", "ISIC_ND1_Issuer_ICA.pem", "", 0, 0);
    test_ocsp("NON-DELEGATED; Root CA -> Intermediate CA",
              "ND2.ors", "ISIC_ND2_Issuer_Root.pem", "", 0, 0);
    test_ocsp("NON-DELEGATED; Root CA -> EE",
              "ND3.ors", "ISIC_ND3_Issuer_Root.pem", "", 0, 0);
    test_ocsp("DELEGATED; Intermediate CA -> EE",
              "D1.ors", "ISIC_D1_Issuer_ICA.pem", "", 0, 0);
    test_ocsp("DELEGATED; Root CA -> Intermediate CA",
              "D2.ors", "ISIC_D2_Issuer_Root.pem", "", 0, 0);
    test_ocsp("DELEGATED; Root CA -> EE",
              "D3.ors", "ISIC_D3_Issuer_Root.pem", "", 0, 0);
};

my $cert = data_file("cert.pem");
my $key = data_file("key.pem");
subtest "=== OCSP API TESTS===" => sub {
    plan tests => 1;

    ok(run(test(["ocspapitest", $cert, $key,
                 srctop_file("test", "certs", "ee-cert.pem"),
                 srctop_file("test", "certs", "ee-key.pem"),
                 srctop_file("test", "certs", "ca-cert.pem")])),
                 "running ocspapitest");
};

subtest "=== OCSP VERIFICATION TESTS ===" => sub {
    plan tests => 1;

    ok(run(test(["ocsptest"])), "running ocsptest");
};

subtest "=== UNTRUSTED ISSUER HINTS ===" => sub {
    plan tests => 1;

    test_ocsp("NON-DELEGATED; invalid issuer via -issuer",
              "ND1.ors", "ND1_Cross_Root.pem",
              "ISIC_ND1_Issuer_ICA.pem", 1, 0, "-issuer");
};

subtest "=== OCSP handling of identical input and output files ===" => sub {
    plan tests => 5;

    my $inout1 = "req.der";
    my $backup1 = "backup.der";
    ok(run(app(['openssl', 'ocsp', '-issuer', $cert, '-cert', $cert,
                '-reqout', $inout1])), "produce dummy request input");
    copy($inout1, $backup1);
    ok(run(app(['openssl', 'ocsp', '-reqin', $inout1, '-reqout', $inout1])));
    ok(!compare($inout1, $backup1), "copied request $inout1 did not change");

    my $inout2 = "ND1.dat";
    my $backup2 = "backup.dat";
    copy($inout2, $backup2);
    ok(run(app(['openssl', 'ocsp', '-respin', $inout2, '-respout', $inout2, '-noverify'])));
    ok(!compare($inout2, $backup2), "copied response $inout2 did not change");
};

subtest "=== OCSP offline request/responder/verify round-trip ===" => sub {
    plan tests => 6;

    # Offline round-trip: build a request, answer it with the built-in
    # responder using a static index, then verify the response.
    my $issuer = catfile($ocspdir, "intermediate-cert.pem");
    my $ee     = catfile($ocspdir, "server-cert.pem");
    my $index  = catfile($ocspdir, "index.txt");
    my $rsigner = catfile($ocspdir, "ocsp.pem");
    my $root   = catfile($ocspdir, "root-cert.pem");

    # The serial of server-cert.pem is listed as valid in index.txt, so its
    # status is "good"; a serial absent from the index yields "unknown".
    my $roundtrip = sub {
        my ($title, $reqargs, $status) = @_;
        my $req = "rt-req.der";
        my $resp = "rt-resp.der";

        ok(run(app(['openssl', 'ocsp', '-issuer', $issuer, @$reqargs,
                    '-reqout', $req])),
           "$title: produce request");
        ok(run(app(['openssl', 'ocsp', '-index', $index, '-rsigner', $rsigner,
                    '-CA', $issuer, '-reqin', $req, '-respout', $resp])),
           "$title: responder produces response");
        # Passing the request again lets print_ocsp_summary report the status.
        ok(run(app(['openssl', 'ocsp', '-issuer', $issuer, @$reqargs,
                    '-no_nonce', '-respin', $resp, '-CAfile', $root,
                    '-verify_other', $rsigner,
                    '-no-CApath', '-no-CAstore'])),
           "$title: verify self-generated response ($status)");
    };

  SKIP: {
        # The responder certificates use EC keys.
        skip "EC is not supported by this OpenSSL build", 6 if disabled("ec");

        $roundtrip->("GOOD (by cert)", ['-cert', $ee], "good");
        $roundtrip->("UNKNOWN (by serial)", ['-serial', '0x1234'], "unknown");
    }
};


# Read the decoded OCSP text produced by the CLI, not its diagnostic stream.
sub rfc9919_text {
    my ($file) = @_;
    open my $fh, '<', $file or die "Cannot open $file: $!";
    local $/;
    my $text = <$fh> // '';
    close $fh;
    return $text;
}

subtest "=== RFC 9919 REQUEST TESTS ===" => sub {
    plan skip_all => "EC is not supported by this OpenSSL build"
        if disabled("ec");
    plan tests => 17;

    my $issuer = catfile($ocspdir, "intermediate-cert.pem");
    my $ee = catfile($ocspdir, "server-cert.pem");
    my @certargs = ('-issuer', $issuer, '-cert', $ee);

    ok(run(app(['openssl', 'ocsp', '-rfc9919', @certargs,
                '-reqout', 'rfc9919-req.der'])),
       "RFC 9919 request generation succeeds");
    ok(run(app(['openssl', 'ocsp', '-reqin', 'rfc9919-req.der',
                '-req_text'], stdout => 'rfc9919-req.txt')),
       "RFC 9919 request can be decoded");
    my $text = rfc9919_text('rfc9919-req.txt');
    like($text, qr/^\s*Hash Algorithm:\s*sha256\s*$/mi,
         "RFC 9919 request uses SHA-256");
    unlike($text, qr/OCSP Nonce/i, "RFC 9919 omits nonce by default");

    ok(run(app(['openssl', 'ocsp', @certargs, '-req_text',
                '-reqout', 'rfc9919-legacy.der'],
               stdout => 'rfc9919-legacy.txt')),
       "legacy request generation succeeds");
    $text = rfc9919_text('rfc9919-legacy.txt');
    like($text, qr/^\s*Hash Algorithm:\s*sha1\s*$/mi,
         "legacy CLI request uses SHA-1");
    like($text, qr/OCSP Nonce/i, "legacy request retains default nonce");

    ok(run(app(['openssl', 'ocsp', @certargs, '--rfc9919', '-req_text'],
               stdout => 'rfc9919-double-dash.txt')),
       "--rfc9919 is accepted after -cert");
    like(rfc9919_text('rfc9919-double-dash.txt'),
         qr/^\s*Hash Algorithm:\s*sha256\s*$/mi,
         "late --rfc9919 selects SHA-256");

    ok(run(app(['openssl', 'ocsp', '-rfc9919', @certargs, '-nonce',
                '-req_text'], stdout => 'rfc9919-nonce.txt')),
       "explicit nonce is accepted");
    like(rfc9919_text('rfc9919-nonce.txt'), qr/OCSP Nonce/i,
         "explicit nonce is present");

    ok(run(app(['openssl', 'ocsp', '-rfc9919', '-reqin',
                'rfc9919-req.der', '-req_text'])),
       "imported single SHA-256 request is accepted");

    with({ exit_checker => sub { return shift == 1; } }, sub {
        ok(run(app(['openssl', 'ocsp', '-rfc9919', @certargs,
                    '-cert', $ee, '-reqout', 'rfc9919-multi.der'])),
           "RFC 9919 rejects multiple certificates");
        ok(run(app(['openssl', 'ocsp', '-rfc9919', '-sha1', @certargs,
                    '-reqout', 'rfc9919-explicit-sha1.der'])),
           "RFC 9919 rejects explicit SHA-1");
        ok(run(app(['openssl', 'ocsp', '-rfc9919', '-reqin',
                    'rfc9919-legacy.der'])),
           "RFC 9919 rejects imported SHA-1 request");
    });
    ok(run(app(['openssl', 'ocsp', '-sha256', @certargs, '-cert', $ee,
                '-no_nonce', '-reqout', 'rfc9919-legacy-multi.der'])),
       "legacy mode allows multiple SHA-256 certificate IDs");
    with({ exit_checker => sub { return shift == 1; } }, sub {
        ok(run(app(['openssl', 'ocsp', '-rfc9919', '-reqin',
                    'rfc9919-legacy-multi.der'])),
           "RFC 9919 rejects imported multi-certificate request");
    });
};

subtest "=== RFC 9919 OFFLINE RESPONDER TESTS ===" => sub {
    plan skip_all => "EC is not supported by this OpenSSL build"
        if disabled("ec");
    plan tests => 17;

    my $issuer = catfile($ocspdir, "intermediate-cert.pem");
    my $ee = catfile($ocspdir, "server-cert.pem");
    my $index = catfile($ocspdir, "index.txt");
    my $rsigner = catfile($ocspdir, "ocsp.pem");
    my $root = catfile($ocspdir, "root-cert.pem");
    my @certargs = ('-issuer', $issuer, '-cert', $ee);
    my @responder = ('-index', $index, '-rsigner', $rsigner,
                     '-CA', $issuer);
    my @verify = ('-CAfile', $root, '-verify_other', $rsigner,
                  '-no-CApath', '-no-CAstore');

    ok(run(app(['openssl', 'ocsp', '-rfc9919', @certargs,
                '-reqout', 'rfc9919-rt-req.der'])),
       "produce SHA-256 request for offline responder");
    ok(run(app(['openssl', 'ocsp', '-rfc9919', @responder,
                '-reqin', 'rfc9919-rt-req.der',
                '-respout', 'rfc9919-rt-resp.der', '-resp_text'],
               stdout => 'rfc9919-rt-resp.txt')),
       "RFC 9919 responder produces response");
    my $text = rfc9919_text('rfc9919-rt-resp.txt');
    like($text, qr/OCSP Response Status:\s*successful/i,
         "response status is successful");
    like($text, qr/Cert Status:\s*good/i, "known certificate is good");
    like($text, qr/^\s*Responder Id:\s*[0-9a-f]{40}\s*$/mi,
         "default ResponderID is byKey");
    like($text, qr/Next Update:/i, "nextUpdate is present by default");
    ok(run(app(['openssl', 'ocsp', '-rfc9919', @certargs, @verify,
                '-respin', 'rfc9919-rt-resp.der'],
               stdout => 'rfc9919-rt-verify.txt')),
       "verify RFC 9919 response against trusted CA");
    like(rfc9919_text('rfc9919-rt-verify.txt'), qr/: good\b/,
         "verified certificate status is good");

    ok(run(app(['openssl', 'ocsp', '-rfc9919', @responder,
                '-no_resp_key_id', '-reqin', 'rfc9919-rt-req.der',
                '-respout', 'rfc9919-byname.der', '-resp_text'],
               stdout => 'rfc9919-byname.txt')),
       "explicit byName response generation succeeds");
    $text = rfc9919_text('rfc9919-byname.txt');
    like($text, qr/^\s*Responder Id:\s*[^\r\n]*=/mi,
         "explicit byName override identifies signer by name");

    # A legacy responder can produce a SHA-256 response without nextUpdate.
    ok(run(app(['openssl', 'ocsp', @responder,
                '-reqin', 'rfc9919-rt-req.der',
                '-respout', 'rfc9919-no-nextupdate.der', '-resp_text'],
               stdout => 'rfc9919-no-nextupdate.txt')),
       "produce legacy response without nextUpdate");
    unlike(rfc9919_text('rfc9919-no-nextupdate.txt'), qr/Next Update:/i,
           "legacy response has no nextUpdate");
    ok(run(app(['openssl', 'ocsp', '-sha256', @certargs, '-no_nonce', @verify,
                '-respin', 'rfc9919-no-nextupdate.der'])),
       "legacy client accepts response without nextUpdate");
    with({ exit_checker => sub { return shift == 1; } }, sub {
        ok(run(app(['openssl', 'ocsp', '-rfc9919', @certargs, @verify,
                    '-respin', 'rfc9919-no-nextupdate.der'],
                   stderr => 'rfc9919-no-nextupdate.err')),
           "RFC 9919 client rejects missing nextUpdate");
    });
    like(rfc9919_text('rfc9919-no-nextupdate.err'),
         qr/Invalid RFC 9919 response entry/i,
         "rejection is caused by RFC 9919 response validation");

    ok(run(app(['openssl', 'ocsp', '-rfc9919', '-issuer', $issuer,
                '-serial', '0x1234', '-reqout', 'rfc9919-unknown.der'])),
       "produce request for unknown serial");
    # The network persistence test separately exercises the actual accept loop.
    # An offline responder may exit nonzero after writing an OCSP error response.
    unlink 'rfc9919-unauthorized.der';
    run(app(['openssl', 'ocsp', '-rfc9919', @responder,
             '-reqin', 'rfc9919-unknown.der',
             '-respout', 'rfc9919-unauthorized.der']));
    with({ exit_checker => sub { return shift == 1; } }, sub {
        my $ok = run(app(['openssl', 'ocsp', '-respin',
                          'rfc9919-unauthorized.der', '-resp_text'],
                         stdout => 'rfc9919-unauthorized.txt'));
        ok($ok && rfc9919_text('rfc9919-unauthorized.txt') =~ /unauthorized\s*\(6\)/i,
           "unknown serial produces OCSP unauthorized (6)");
    });
};
