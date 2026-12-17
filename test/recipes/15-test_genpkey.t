#! /usr/bin/env perl
# Copyright 2022-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT with app_fails slurp_file/;
use OpenSSL::Test::Utils;

setup("test_genpkey");

my @algs = ();
push @algs, qw(RSA) unless disabled("rsa");
push @algs, qw(DSA) unless disabled("dsa");
push @algs, qw(DH DHX) unless disabled("dh");
push @algs, qw(EC) unless disabled("ec");
push @algs, qw(X25519 X448) unless disabled("ecx");
push @algs, qw(SM2) unless disabled("sm2");

plan tests => scalar(@algs) + 7;

foreach (@algs) {
    my $alg = $_;

    ok(run(app([ 'openssl', 'genpkey', '-algorithm', $alg, '-help'])),
       "show genpkey pkeyopt values for $alg");
}

SKIP: {
    skip "RSA is not supported by this OpenSSL build", 1 if disabled("rsa");

    subtest "genpkey with a cipher encrypts the private key" => sub {
        plan tests => 3;

        my $key = "genpkey_enc.pem";

        ok(run(app(['openssl', 'genpkey', '-algorithm', 'RSA',
                    '-pkeyopt', 'rsa_keygen_bits:512',
                    '-aes256', '-pass', 'pass:secret', '-out', $key])),
           "Generate an AES-256 encrypted RSA key");
        ok(run(app(['openssl', 'pkey', '-in', $key,
                    '-passin', 'pass:secret', '-noout'])),
           "Read the encrypted key back with the correct passphrase");
        # A wrong passphrase must not decrypt the key.
        with({ exit_checker => sub { return shift == 1; } },
            sub {
                ok(run(app(['openssl', 'pkey', '-in', $key,
                            '-passin', 'pass:wrong', '-noout'])),
                   "Reading with a wrong passphrase fails");
            });
    };
}

SKIP: {
    skip "DSA is not supported by this OpenSSL build", 1 if disabled("dsa");

    # A cipher only encrypts a private key, so it is rejected with -genparam.
    with({ exit_checker => sub { return shift == 1; } },
        sub {
            ok(run(app(['openssl', 'genpkey', '-genparam', '-algorithm', 'DSA',
                        '-pkeyopt', 'dsa_paramgen_bits:512', '-aes256'])),
               "Cannot use a cipher with -genparam");
        });
}

subtest "genpkey error cases" => sub {
    plan tests => 26;

    app_fails('genpkey', "no algorithm or parameter file should fail",
              qr/Use -help for summary/);
    app_fails('genpkey', "extra positional argument should fail",
              qr/Extra option: "extra"/,
              '-algorithm', 'RSA', 'extra');
    app_fails('genpkey', "invalid output format should fail",
              qr/Invalid format "BAD" for option -outform/,
              '-outform', 'BAD', '-algorithm', 'RSA');
    app_fails('genpkey', "parameter file with -genparam should fail",
              qr/Use -help for summary/,
              '-genparam', '-paramfile', 'dsagen.pem');
    app_fails('genpkey', "Reject -text_pub with -genparam",
              qr/Cannot use -text_pub with -genparam option/,
              '-genparam', '-algorithm', 'EC',
              '-pkeyopt', 'ec_paramgen_curve:P-256', '-text_pub');
    foreach my $opts (['-text', '-text_pub'], ['-text_pub', '-text']) {
        app_fails('genpkey', "Reject @$opts",
                  qr/Cannot use -text and -text_pub together/,
                  '-algorithm', 'RSA', '-noout', @$opts);
    }
    app_fails('genpkey', "unknown algorithm should fail",
              qr/Error initializing FOO context/,
              '-algorithm', 'FOO');
    app_fails('genpkey', "unknown key option should fail",
              qr/Error setting bad:1 parameter/,
              '-algorithm', 'RSA', '-pkeyopt', 'bad:1');
    app_fails('genpkey', "unknown cipher option should fail",
              qr/Unknown option or cipher: badcipher/,
              '-algorithm', 'RSA', '-badcipher');
    app_fails('genpkey', "invalid pass argument should fail",
              qr/Error getting password/,
              '-algorithm', 'RSA', '-pass', 'bad:secret');
    app_fails('genpkey', "nonexistent parameter file should fail",
              qr/Can't open parameter file/,
              '-paramfile', 'nonexistent.pem');

    my $garbage = "garbage.pem";
    open(my $fh, '>', $garbage) or die "Cannot write $garbage: $!";
    print $fh "not a valid params file\n";
    close($fh);
    app_fails('genpkey', "garbage parameter file should fail",
              qr/Error reading parameter file/,
              '-paramfile', $garbage);
};

subtest "genpkey verbose mode" => sub {
    plan tests => 4;

    my $stderr_file = "genpkey_verbose.txt";

    ok(run(app(['openssl', 'genpkey', '-verbose', '-algorithm', 'RSA',
                '-pkeyopt', 'rsa_keygen_bits:2048',
                '-out', 'genpkey-verbose.pem'],
               stderr => $stderr_file)),
       "genpkey -verbose generates a key");
    my $err = slurp_file($stderr_file);
    ok($err =~ qr/Generating RSA key/,
       "-verbose reports the key generation");

    ok(run(app(['openssl', 'genpkey', '-quiet', '-algorithm', 'RSA',
                '-pkeyopt', 'rsa_keygen_bits:2048',
                '-out', 'genpkey-quiet.pem'],
               stderr => $stderr_file)),
       "genpkey -quiet generates a key");
    $err = slurp_file($stderr_file);
    ok($err !~ qr/Generating RSA key/,
       "-quiet does not report the key generation");
    unlink($stderr_file) if -f $stderr_file;
};

SKIP: {
    skip "EC is not supported by this OpenSSL build", 1 if disabled("ec");

    subtest "genpkey preserves unused output files" => sub {
        plan tests => 6;

        my $params = "genpkey_params.pem";
        my $pubkey = "genpkey_unused.pub";
        my @cmd = ('openssl', 'genpkey', '-genparam', '-algorithm', 'EC',
                   '-pkeyopt', 'ec_paramgen_curve:P-256',
                   '-out', $params);

        unlink($pubkey) if -e $pubkey;

        ok(!run(app([@cmd, '-outpubkey', $pubkey])),
           "Reject -outpubkey with -genparam");
        ok(!-e $pubkey, "No unused public key file is created");

        open(my $fh, '>', $pubkey) or die "Cannot write $pubkey: $!";
        print $fh "original content\n";
        close($fh);

        ok(!run(app([@cmd, '-outpubkey', $pubkey])),
           "Reject -outpubkey with an existing public key file");
        ok(slurp_file($pubkey) eq "original content\n",
           "Existing public key file is preserved");

        ok(run(app([@cmd])), "Generate EC parameters");

        ok(run(app(['openssl', 'pkeyparam', '-in', $params, '-noout',
                    '-check'])), "Validate the generated parameters");
    };
}

subtest "genpkey key output options" => sub {
    my @cases = ();

    push @cases, ['RSA', 'rsa_keygen_bits:2048', qr/^privateExponent:/m]
        unless disabled("rsa");
    push @cases, ['EC', 'ec_paramgen_curve:P-256', qr/^priv:/m]
        unless disabled("ec");

    plan skip_all => "No supported key algorithms" unless @cases;
    plan tests => 26 * scalar(@cases);

    foreach my $case (@cases) {
        my ($alg, $opt, $private) = @$case;
        my @cmd = ('openssl', 'genpkey', '-algorithm', $alg, '-pkeyopt', $opt);
        my $file = "genpkey_$alg.out";

        # With -noout, an unused output file must not be created.
        unlink($file) if -e $file;

        ok(run(app([@cmd, '-noout', '-out', $file])),
           "$alg: Generate key with -noout and -out");
        ok(!-e $file, "$alg: No output file is created");

        # An existing output file must not be overwritten either.
        open(my $fh, '>', $file) or die "Cannot write $file: $!";
        print $fh "original content\n";
        close($fh);

        ok(run(app([@cmd, '-noout', '-out', $file])),
           "$alg: Generate key with -noout and an existing output file");
        ok(slurp_file($file) eq "original content\n",
           "$alg: Existing output file is preserved");

        foreach my $format ("PEM", "DER") {
            my $pubkey = "genpkey_${alg}_$format.pub";

            ok(run(app([@cmd, '-outform', $format, '-noout'],
                       stdout => $file)),
               "$alg: Generate key with -noout ($format)");
            ok(-z $file, "$alg: No private key output ($format)");

            ok(run(app([@cmd, '-outform', $format, '-noout',
                        '-outpubkey', $pubkey], stdout => $file)),
               "$alg: Generate key with -noout and -outpubkey ($format)");
            ok(-z $file,
               "$alg: No private key output with -outpubkey ($format)");
            ok(run(app(['openssl', 'pkey', '-pubin', '-in', $pubkey,
                        '-inform', $format, '-noout', '-pubcheck'])),
               "$alg: Validate public key ($format)");

            ok(run(app([@cmd, '-outform', $format, '-noout', '-outpubkey', '-'],
                       stdout => $file)),
               "$alg: Output $format public key to stdout");
            ok(run(app(['openssl', 'pkey', '-pubin', '-in', $file,
                        '-inform', $format, '-noout', '-pubcheck'])),
               "$alg: Validate $format public key from stdout");
        }

        ok(run(app([@cmd, '-noout', '-text'], stdout => $file)),
           "$alg: Generate key with -noout and -text");

        my $text = slurp_file($file);

        ok($text =~ qr/Private-Key:/ && $text =~ $private
               && $text !~ qr/-----BEGIN /,
           "$alg: Only private key text is printed");

        ok(run(app([@cmd, '-text_pub'], stdout => $file)),
           "$alg: Generate key with -text_pub");

        $text = slurp_file($file);

        ok($text =~ qr/-----BEGIN PRIVATE KEY-----/
               && $text =~ qr/Public-Key:/ && $text !~ qr/Private-Key:/
               && $text !~ $private,
           "$alg: Private key PEM and public key text are printed");

        ok(run(app([@cmd, '-noout', '-text_pub', '-outpubkey', '-'],
                   stdout => $file)),
           "$alg: Generate key with -noout, -text_pub and -outpubkey");

        $text = slurp_file($file);

        ok($text =~ qr/-----BEGIN PUBLIC KEY-----/
               && $text !~ qr/-----BEGIN PRIVATE KEY-----/
               && $text =~ qr/Public-Key:/
               && $text !~ qr/Private-Key:/
               && $text !~ $private,
           "$alg: Only public key PEM and text are printed");

        ok(run(app([@cmd, '-noout', '-text_pub', '-out', $file])),
           "$alg: Generate key with -noout, -text_pub and -out");

        $text = slurp_file($file);
        ok($text =~ qr/Public-Key:/ && $text !~ qr/Private-Key:/
               && $text !~ $private && $text !~ qr/-----BEGIN /,
           "$alg: Only public key text is printed");
    }
};

SKIP: {
    skip "EC is not supported by this OpenSSL build", 1 if disabled("ec");

    subtest "genpkey -noout preserves parameter output" => sub {
        plan tests => 5;

        my $params = "genpkey_noout_params.pem";
        my @cmd = ('openssl', 'genpkey', '-genparam', '-algorithm', 'EC',
                   '-pkeyopt', 'ec_paramgen_curve:P-256', '-noout');

        ok(run(app([@cmd, '-out', $params])),
           "Generate EC parameters with -noout");
        ok(run(app(['openssl', 'pkeyparam', '-in', $params, '-noout',
                    '-check'])),
           "Validate the generated parameters");

        ok(run(app([@cmd, '-text', '-out', $params])),
           "Generate EC parameters with -noout and -text");
        ok(run(app(['openssl', 'pkeyparam', '-in', $params, '-noout',
                    '-check'])),
           "Validate the generated parameters with text output");

        my $text = slurp_file($params);

        ok($text =~ qr/-----BEGIN EC PARAMETERS-----/
               && $text =~ qr/ASN1 OID: prime256v1/,
           "Both encoded parameters and parameter text are printed");
    };
}
