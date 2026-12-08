#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html


use strict;
use warnings;

use POSIX;
use File::Spec::Functions qw/catfile/;
use File::Compare qw/compare_text compare/;
use File::Copy;
use OpenSSL::Test qw/:DEFAULT srctop_dir srctop_file bldtop_dir bldtop_file with data_file/;

use OpenSSL::Test::Utils;

BEGIN {
    setup("test_cms_cades_t");
}

use lib srctop_dir('Configurations');
use lib bldtop_dir('.');

plan skip_all => "CMS is not supported by this OpenSSL build"
    if disabled("cms");
plan skip_all => "TS is not supported by this OpenSSL build"
    if disabled("ts");

my $datadir = srctop_dir("test", "recipes", "80-test_cms_cades_t_data");
my $smdir    = srctop_dir("test", "smime-certs");
my $smcont   = srctop_file("test", "smcont.txt");
my $catsacnf = srctop_file("test", "cades_tsa.cnf");
my $smcont_zero = srctop_file("test", "smcont_zero.txt");
my ($no_des, $no_dh, $no_dsa, $no_ec, $no_ec2m, $no_rc2, $no_zlib)
    = disabled qw/des dh dsa ec ec2m rc2 zlib/;

plan tests => 1;

my $smrsa1024 = catfile($smdir, "smrsa1024.pem");
my $smrsa1 = catfile($smdir, "smrsa1.pem");
my $smroot = catfile($smdir, "smroot.pem");
my $tsroot = catfile($smdir, "tsroot.pem");

subtest "CMS code signing with CAdES Baseline-T test" => sub {
    plan tests => 43;
    my $tmp_sig_file = "tmp_signature.p7s";
    my $dgst_sig_file = "signature.bin";
    my $sig_file = "signature.p7s";
    my $req_file = "request.tsq";
    my $resp_file = "response.tsr";
    my $expired_sig_file = catfile($datadir, "expired_signature_cades_t.cms");

    ok(run(app(["openssl", "cms", "-sign", "-cades", "-in", $smcont,
                   "-certfile", catfile($smdir, "smroot.pem"),
                   "-signer", catfile($smdir, "csrsa1.pem"),
                   "-out", $tmp_sig_file,
                   "-outform", "DER",
                   "-signature", $dgst_sig_file])),
        "accept perform CMS signature with code signing certificate and export internal signature digest");

    ok(run(app(["openssl", "ts", "-query", "-config", $catsacnf,
                   "-data", $dgst_sig_file,
                   "-cert", "-sha256", "-no_nonce",
                   "-out", $req_file])),
        "accept create timestamp request for signature digest");

    ok(run(app(["openssl", "ts", "-reply", "-config", $catsacnf,
                   "-queryfile", $req_file,
                   "-chain", $tsroot, # overrides "cert" in config file
                   "-signer", catfile($smdir, "tsrsa1.pem"),
                   "-inkey", catfile($smdir, "tsrsa1.pem"),
                   "-out", $resp_file])),
        "accept create timestamp response for signature digest");

    # ts -reply does not fail hard but encodes error messages into the
    # response. Therefore the reply has to be tested explicitly.
    ok(run(app(["openssl", "ts", "-verify", "-config", $catsacnf,
                   "-data", $dgst_sig_file,
                   "-CAfile", $tsroot,
                   "-in", $resp_file])),
        "accept verify timestamp response for signature digest");

    ok(run(app(["openssl", "cms", "-cades",
                   "-extend_signature_tst", $resp_file,
                   "-in", $tmp_sig_file, "-inform", "DER",
                   "-out", $sig_file, "-outform", "DER"])),
        "accept extend CMS signature with timestamp to reach CAdES Baseline-T");

    ok(run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                    "-in", $sig_file, "-inform", "DER",
                    "-CAfile", $smroot,
                    "-tsa_CAfile", $tsroot,
                    "-purpose", "codesign",
                    "-content", $smcont])),
       "accept verify CMS signature with code signing certificate for purpose code signing in CAdES Baseline-T");

    # now repeat the same operation(s) but with openssl ts -reply providing
    # a timestamp token instead of a timestamp response

    ok(run(app(["openssl", "ts", "-reply", "-config", $catsacnf,
                   "-queryfile", $req_file,
                   "-chain", $tsroot, # overrides "cert" in config file
                   "-signer", catfile($smdir, "tsrsa1.pem"),
                   "-inkey", catfile($smdir, "tsrsa1.pem"),
                   "-out", $resp_file, "-token_out"])),
        "accept create timestamp response for signature digest");

    # ts -reply does not fail hard but encodes error messages into the
    # response. Therefore the reply has to be tested explicitly.
    ok(run(app(["openssl", "ts", "-verify", "-config", $catsacnf,
                   "-data", $dgst_sig_file,
                   "-CAfile", $tsroot,
                   "-in", $resp_file, "-token_in"])),
        "accept verify timestamp response for signature digest");

    ok(run(app(["openssl", "cms", "-cades",
                   "-extend_signature_tst", $resp_file, "-token_in",
                   "-in", $tmp_sig_file, "-inform", "DER",
                   "-out", $sig_file, "-outform", "DER"])),
        "accept extend CMS signature with timestamp to reach CAdES Baseline-T");

    ok(run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                    "-in", $sig_file, "-inform", "DER",
                    "-CAfile", $smroot,
                    "-tsa_CAfile", $tsroot,
                    "-purpose", "codesign",
                    "-content", $smcont])),
       "accept verify CMS signature with code signing certificate for purpose code signing in CAdES Baseline-T");

    # verifying with only the signer's -CAfile (not trusting the independent
    # TSA root via -tsa_CAfile) must fail, proving the TSA trust store is
    # genuinely independent of the CMS signer trust store
    ok(!run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                    "-in", $sig_file, "-inform", "DER",
                    "-CAfile", $smroot,
                    "-purpose", "codesign",
                    "-content", $smcont])),
       "fail verify CMS signature in CAdES Baseline-T when the TSA root is not supplied via -tsa_CAfile");

    # test signature with an already expired certificate but with CAdES B-T
    # Shall fail without -cades but succeed with -cades
    ok(!run(app(["openssl", "cms", "-verify", "-binary",
                    "-in", $expired_sig_file, "-inform", "DER",
                    "-CAfile", catfile($smdir, "smroot.pem"),
                    "-purpose", "codesign",
                    "-content", $smcont])),
       "fail verify CMS signature with expired code signing certificate");

    ok(run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                    "-in", $expired_sig_file, "-inform", "DER",
                    "-CAfile", catfile($smdir, "smroot.pem"),
                    "-purpose", "codesign",
                    "-content", $smcont])),
       "accept verify CMS signature with expired code signing certificate for purpose code signing in CAdES Baseline-T");

    # an explicit -attime must take precedence over the timestamp time
    ok(!run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                    "-in", $expired_sig_file, "-inform", "DER",
                    "-CAfile", catfile($smdir, "smroot.pem"),
                    "-purpose", "codesign",
                    "-attime", time(),
                    "-content", $smcont])),
       "fail verify CAdES Baseline-T signature at an explicit -attime after expiry");

    # extending S/MIME messages must keep the signed content
    foreach my $form (["detached"], ["opaque", "-nodetach"]) {
        my ($name, @opts) = @$form;
        my $smime_sig = "$name.smime";
        my $smime_ext = "$name-extended.smime";

        ok(run(app(["openssl", "cms", "-sign", "-cades", "-in", $smcont,
                       "-signer", catfile($smdir, "csrsa1.pem"), @opts,
                       "-out", $smime_sig, "-signature", $dgst_sig_file])),
           "sign $name S/MIME message");
        ok(run(app(["openssl", "ts", "-query", "-config", $catsacnf,
                       "-data", $dgst_sig_file, "-cert", "-sha256",
                       "-no_nonce", "-out", $req_file]))
           && run(app(["openssl", "ts", "-reply", "-config", $catsacnf,
                       "-queryfile", $req_file, "-chain", $tsroot,
                       "-signer", catfile($smdir, "tsrsa1.pem"),
                       "-inkey", catfile($smdir, "tsrsa1.pem"),
                       "-out", $resp_file])),
           "timestamp $name S/MIME signature");
        ok(run(app(["openssl", "cms", "-cades",
                       "-extend_signature_tst", $resp_file,
                       "-in", $smime_sig, "-out", $smime_ext])),
           "extend $name S/MIME signature");
        ok(run(app(["openssl", "cms", "-verify", "-cades", "-in", $smime_ext,
                       "-CAfile", $smroot, "-tsa_CAfile", $tsroot,
                       "-purpose", "codesign", "-out", "$name.txt"])),
           "verify extended $name S/MIME signature without -content");
    }

    # -extend_signature_tst conflicts with other operations, in either order
    ok(!run(app(["openssl", "cms", "-verify", "-cades",
                    "-extend_signature_tst", $resp_file,
                    "-in", $sig_file, "-inform", "DER"])),
       "reject -extend_signature_tst after -verify");

    # several timeStampToken attributes on one signer
    my $stamp = sub {
        my ($data, $out, $chain) = @_;
        return run(app(["openssl", "ts", "-query", "-config", $catsacnf,
                        "-data", $data, "-cert", "-sha256", "-no_nonce",
                        "-out", $req_file]))
            && run(app(["openssl", "ts", "-reply", "-config", $catsacnf,
                        "-queryfile", $req_file,
                        "-chain", $chain // $tsroot,
                        "-signer", catfile($smdir, "tsrsa1.pem"),
                        "-inkey", catfile($smdir, "tsrsa1.pem"),
                        "-out", $out]));
    };
    my $extend = sub {
        my ($in, $resp, $out) = @_;
        return run(app(["openssl", "cms", "-cades",
                        "-extend_signature_tst", $resp,
                        "-in", $in, "-inform", "DER",
                        "-out", $out, "-outform", "DER"]));
    };
    my $verify = sub {
        my ($in, $tsa) = @_;
        return run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                        "-in", $in, "-inform", "DER", "-CAfile", $smroot,
                        "-tsa_CAfile", $tsa, "-purpose", "codesign",
                        "-content", $smcont]));
    };

    ok($stamp->($dgst_sig_file, "other.tsr")
           && $stamp->($smcont, "mismatch.tsr"),
       "create tokens over the signature and over unrelated data");
    ok($extend->($tmp_sig_file, "other.tsr", "one.p7s")
           && $extend->("one.p7s", "mismatch.tsr", "bad.p7s")
           && !$verify->("bad.p7s", $tsroot),
       "fail verify if any of several timestamp tokens does not match");

    my $concat = sub {
        my $out = shift;
        open my $fh, ">", $out or die;
        foreach my $f (@_) {
            open my $in, "<", $f or die;
            print {$fh} <$in>;
        }
        close $fh;
        return 1;
    };

    # the later token postdates the signer's expiry; the earlier one must win
    $concat->("roots.pem", $smroot, $tsroot);
    # repeated certificates make the later token sort last in the DER SET OF
    $concat->("padded.pem", ($tsroot) x 6);
    ok(run(app(["openssl", "cms", "-cmsout", "-cades", "-inform", "DER",
                    "-in", $expired_sig_file, "-outform", "DER",
                    "-out", "expired.p7s", "-signature", "expired.bin"]))
           && $stamp->("expired.bin", "late.tsr", "padded.pem")
           && $extend->("expired.p7s", "late.tsr", "two.p7s")
           && $verify->("two.p7s", "roots.pem"),
       "use the earliest of several timestamp tokens, later one sorted last");
    # an unpadded later token sorts first
    ok($stamp->("expired.bin", "late.tsr")
           && $extend->("expired.p7s", "late.tsr", "two.p7s")
           && $verify->("two.p7s", "roots.pem"),
       "use the earliest of several timestamp tokens, later one sorted first");

    # CRLs for the checks below; they must not be newer than the timestamp
    open my $cnf, ">", "crl.cnf" or die;
    print {$cnf} "[ca]\ndefault_ca=crl_ca\n[crl_ca]\ndatabase=index.txt\n",
        "default_md=sha256\ndefault_crl_days=30\n";
    close $cnf;
    $concat->("index.txt");
    my $gencrl = sub {
        my ($ca, $out) = @_;
        return run(app(["openssl", "ca", "-gencrl", "-config", "crl.cnf",
                        "-cert", $ca, "-keyfile", $ca, "-out", $out]));
    };

    # signer-specific checks must not be applied to the TSA certificate
    ok(run(app(["openssl", "req", "-new", "-x509", "-days", "30",
                    "-CA", $smroot, "-CAkey", $smroot,
                    "-key", $smrsa1, "-subj", "/CN=signer",
                    "-addext", "subjectAltName=email:signer\@example.com,"
                        . "DNS:signer.example.com,IP:192.0.2.1",
                    "-addext", "certificatePolicies=1.2.3.4",
                    "-out", "idsigner.pem"]))
           && run(app(["openssl", "cms", "-sign", "-cades", "-binary",
                           "-in", $smcont, "-signer", "idsigner.pem",
                           "-inkey", $smrsa1, "-out", "id.p7s",
                           "-outform", "DER", "-signature", "id.bin"]))
           && $gencrl->($smroot, "smcrl.pem")
           && $gencrl->($tsroot, "tscrl.pem")
           && $stamp->("id.bin", "id.tsr")
           && $extend->("id.p7s", "id.tsr", "idt.p7s"),
       "create a timestamped signature of a signer with identities");
    my $check = sub {
        return run(app(["openssl", "cms", "-verify", "-cades", "-binary",
                        "-in", "idt.p7s", "-inform", "DER",
                        "-content", $smcont, @_]));
    };
    foreach my $opts (["-verify_email", "signer\@example.com"],
                      ["-verify_hostname", "signer.example.com"],
                      ["-verify_ip", "192.0.2.1"],
                      ["-policy", "1.2.3.4", "-explicit_policy"]) {
        # a shared trust store, then an independent TSA trust store
        ok($check->("-CAfile", "roots.pem", @$opts)
               && $check->("-CAfile", $smroot, "-tsa_CAfile", $tsroot, @$opts),
           "apply $opts->[0] to the signer only");
    }
    ok(!$check->("-CAfile", $smroot, "-tsa_CAfile", $tsroot,
                 "-verify_email", "other\@example.com"),
       "still apply -verify_email to the signer");
    ok(!$check->("-CAfile", "roots.pem",
                 "-verify_email", "other\@example.com"),
       "still apply -verify_email to the signer without -tsa_CAfile");

    # a CA directory, whose certificates are loaded only when needed
    mkdir "capath" or die;
    foreach my $f ($smroot, $tsroot) {
        my @hash = run(app(["openssl", "x509", "-in", $f, "-noout",
                            "-subject_hash"]), capture => 1);
        chomp @hash;
        copy($f, catfile("capath", "$hash[0].0")) or die;
    }
    ok($check->("-CApath", "capath", "-no-CAfile",
                "-verify_email", "signer\@example.com"),
       "find the TSA root in -CApath with -verify_email");
    ok($check->("-CAstore", "roots.pem", "-no-CAfile", "-no-CApath",
                "-verify_email", "signer\@example.com"),
       "find the TSA root in -CAstore with -verify_email");
    ok($check->("-CAfile", $smroot, "-tsa_CApath", "capath"),
       "find the TSA root in -tsa_CApath");
    mkdir "emptypath" or die;
    ok(!$check->("-CAfile", "roots.pem", "-tsa_CApath", "emptypath"),
       "use only -tsa_CApath for the TSA if given");
    ok($check->("-CAfile", $smroot, "-tsa_CAstore", $tsroot),
       "find the TSA root in -tsa_CAstore");
    ok(!$check->("-CAfile", "roots.pem", "-tsa_CAstore", $smroot),
       "use only -tsa_CAstore for the TSA if given");
    ok(!$check->("-CAfile", "roots.pem",
                 "-policy", "1.2.3.5", "-explicit_policy"),
       "still apply -policy to the signer");

    # CRLs loaded from -CAfile must be used for the TSA chain as well
    ok($concat->("crls.pem", "roots.pem", "smcrl.pem", "tscrl.pem")
           && $check->("-CAfile", "crls.pem", "-crl_check"),
       "use the CRLs from -CAfile for the TSA chain");
    ok($concat->("smcrls.pem", "roots.pem", "smcrl.pem")
           && !$check->("-CAfile", "smcrls.pem", "-crl_check"),
       "fail -crl_check without the CRL of the TSA issuer");
};

