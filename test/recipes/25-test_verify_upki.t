#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;

use File::Path qw/make_path/;
use File::Spec::Functions qw/rel2abs/;
use OpenSSL::Test qw/:DEFAULT srctop_file result_dir/;
use OpenSSL::Test::Utils;

setup("test_verify_upki");

my $upki = !disabled("upki");

plan tests => 15;

my @certspath = qw(test certs);

# The UPKI library looks at these to find its configuration file.  Point
# them at an empty directory so that the outcome does not depend on
# whatever UPKI configuration the machine running the tests happens to
# have.
my $empty = result_dir() . "/upki-empty-home";
make_path($empty);
$ENV{HOME} = $empty;
$ENV{XDG_CONFIG_HOME} = $empty;
$ENV{XDG_CACHE_HOME} = $empty;

sub verify {
    my ($cert, $trusted, $untrusted, @opts) = @_;
    my @args = qw(openssl verify);
    push(@args, @opts);
    for (@$trusted) { push(@args, "-trusted", srctop_file(@certspath, "$_.pem")) }
    for (@$untrusted) { push(@args, "-untrusted", srctop_file(@certspath, "$_.pem")) }
    push(@args, srctop_file(@certspath, "$cert.pem"));
    return run(app([@args]));
}

# -no_upki_check is accepted whether the build supports UPKI or not.  A
# build without UPKI says so, having no check to turn off.
my $warnfile = "upki-option.err";
run(app(["openssl", "verify", "-no_upki_check",
         "-trusted", srctop_file(@certspath, "root-cert.pem"),
         "-untrusted", srctop_file(@certspath, "ca-cert.pem"),
         srctop_file(@certspath, "ee-cert.pem")], stderr => $warnfile));
open(my $wfh, '<', $warnfile) or die "$warnfile: $!";
my $warning = do { local $/; <$wfh> };
close($wfh);

ok($upki ? $warning !~ /no_upki_check/
         : $warning =~ /-no_upki_check has nothing to turn off/,
   "a build " . ($upki ? "with" : "without")
   . " UPKI handles -no_upki_check as it should")
    or diag($warning);

# And so is -upki_check, which a build without UPKI cannot act on either.
$warnfile = "upki-option-on.err";
run(app(["openssl", "verify", "-upki_check",
         "-trusted", srctop_file(@certspath, "root-cert.pem"),
         "-untrusted", srctop_file(@certspath, "ca-cert.pem"),
         srctop_file(@certspath, "ee-cert.pem")], stderr => $warnfile));
open($wfh, '<', $warnfile) or die "$warnfile: $!";
$warning = do { local $/; <$wfh> };
close($wfh);

ok($upki ? $warning !~ /upki_check/
         : $warning =~ /-upki_check has nothing to turn on/,
   "a build " . ($upki ? "with" : "without")
   . " UPKI handles -upki_check as it should")
    or diag($warning);

SKIP: {
    skip "UPKI is not supported in this build", 13 unless $upki;

require_ok(srctop_file('test', 'recipes', 'upkicache.pl'));

# The check is made for TLS purposes without being asked, and the UPKI
# cache holds no revocation data for these certificates, which is not a
# reason to reject them.
ok(verify("ee-cert", ["root-cert"], ["ca-cert"], "-purpose", "sslserver"),
   "sslserver chain verifies when UPKI has no data for it");

ok(verify("ee-cert", ["root-cert"], ["ca-cert"], "-purpose", "sslserver",
          "-no_upki_check"),
   "sslserver chain verifies with -no_upki_check");

# Purposes the UPKI revocation data does not cover are not checked
# against it.  Nothing here can observe that from the outside, as the
# check would pass anyway with no data in the cache; this only shows
# that such verifications keep working.
ok(verify("ee-cert", ["root-cert"], ["ca-cert"], "-purpose", "any"),
   "chain verifies for a purpose UPKI does not cover");

ok(verify("ee-cert", ["root-cert"], ["ca-cert"]),
   "chain verifies with no purpose set");

# Fewer than two certificates gives the UPKI library nothing to work
# with, so no check is attempted even though this is a TLS purpose.
ok(verify("ee-ss-with-keyCertSign", ["ee-ss-with-keyCertSign"], [],
          "-purpose", "sslserver"),
   "self-signed certificate verifies");

# A chain that reaches the UPKI check and is then rejected for an
# unrelated reason stays rejected: the expiry of ee-expired is found by
# internal_verify(), which runs after the UPKI check.
ok(!verify("ee-expired", ["root-cert"], ["ca-cert"], "-purpose", "sslserver"),
   "the UPKI check does not rescue an expired certificate");

# With revocation data that covers the certificate, it is rejected.
#
# embeddedSCTs1.pem is used because the UPKI library looks up revocation
# data by the CT logs a certificate was submitted to, so the certificate
# has to carry an SCT.  It is valid until 2120, so its dates do not come
# into it.
my $ee = "embeddedSCTs1";
my $issuer = "embeddedSCTs1_issuer";

my @pubkey = run(app(["openssl", "x509", "-noout", "-pubkey",
                      "-in", srctop_file(@certspath, "$issuer.pem")]),
                 capture => 1);
my @text = run(app(["openssl", "x509", "-noout", "-text",
                    "-in", srctop_file(@certspath, "$ee.pem")]),
               capture => 1);

# The log id is printed over two lines of colon separated bytes.
my $log_hex = "";
for (my $i = 0; $i < @text; $i++) {
    next unless $text[$i] =~ /Log ID\s*:\s*([0-9A-Fa-f:]+)/;
    $log_hex = $1;
    $log_hex .= $1 if $text[$i + 1] =~ /^\s+([0-9A-Fa-f:]+)\s*$/;
    last;
}
$log_hex =~ s/://g;

my $cachedir = rel2abs(result_dir() . "/upki-cache");
my $conf = rel2abs(result_dir() . "/upki-revoked.cnf");

SKIP: {
    skip "could not read the CT log id out of $ee.pem", 6
        if length($log_hex) != 64;

    upki_write_cache($cachedir, upki_spki_hash(join("", @pubkey)),
                     pack("H*", $log_hex));

    # A backslash is an escape in a TOML basic string and is dropped by
    # the OpenSSL configuration file reader, so a Windows path needs a
    # TOML literal string and doubling for the OpenSSL configuration.
    my $toml = rel2abs(result_dir() . "/upki-revoked.toml");
    open(my $fh, '>', $toml) or die "$toml: $!";
    print $fh "cache-dir = '$cachedir'\n\n[revocation]\n"
        . "fetch-url = 'https://upki.rustls.dev/revocation/'\n";
    close($fh);

    my $escaped = $toml;
    $escaped =~ s|\\|\\\\|g;
    open($fh, '>', $conf) or die "$conf: $!";
    print $fh "openssl_conf = openssl_init\n\n[openssl_init]\n"
        . "upki_section = upki_sect\n\n[upki_sect]\nconfig = $escaped\n";
    close($fh);

    # The same, with the check deactivated.
    my $offconf = rel2abs(result_dir() . "/upki-off.cnf");
    open($fh, '>', $offconf) or die "$offconf: $!";
    print $fh "openssl_conf = openssl_init\n\n[openssl_init]\n"
        . "upki_section = upki_sect\n\n[upki_sect]\nactivate = no\n"
        . "config = $escaped\n";
    close($fh);

    # Without the configuration naming that cache nothing is revoked, so
    # a failure below is the cache being read rather than the chain
    # being bad for some other reason.
    ok(verify($ee, [$issuer], [], "-purpose", "sslserver"),
       "the chain verifies without the revocation data");

    local $ENV{OPENSSL_CONF} = $conf;

    # Checking for the revocation error specifically, so that the case
    # cannot be satisfied by a verification that failed for a reason of
    # its own rather than by the cache having been read.
    my $errfile = "upki-verify.err";
    my $accepted = run(app(["openssl", "verify", "-purpose", "sslserver",
                            "-trusted", srctop_file(@certspath, "$issuer.pem"),
                            srctop_file(@certspath, "$ee.pem")],
                           stderr => $errfile));
    open($fh, '<', $errfile) or die "$errfile: $!";
    my $err = do { local $/; <$fh> };
    close($fh);

    ok(!$accepted && $err =~ /certificate revoked/,
       "the chain is rejected as revoked with revocation data covering it")
        or diag($err);

    ok(verify($ee, [$issuer], [], "-purpose", "sslserver", "-no_upki_check"),
       "the same chain verifies with -no_upki_check");

    # activate = no is the same answer from the configuration file,
    # and is only the default: -upki_check asks for the check anyway.
    $ENV{OPENSSL_CONF} = $offconf;

    ok(verify($ee, [$issuer], [], "-purpose", "sslserver"),
       "the same chain verifies with activate = no");

    my $onerr = "upki-activate-on.err";
    my $onok = run(app(["openssl", "verify", "-purpose", "sslserver",
                        "-upki_check",
                        "-trusted", srctop_file(@certspath, "$issuer.pem"),
                        srctop_file(@certspath, "$ee.pem")],
                       stderr => $onerr));
    open($fh, '<', $onerr) or die "$onerr: $!";
    my $onout = do { local $/; <$fh> };
    close($fh);

    ok(!$onok && $onout =~ /certificate revoked/,
       "-upki_check asks for the check that activate = no turned off")
        or diag($onout);

    $ENV{OPENSSL_CONF} = $conf;

    # Revocation data the UPKI library cannot parse leaves the status of
    # the certificate unknown, which is not a reason to reject it, and in
    # particular not a reason to call it revoked.  This pins the cache
    # being read at all: were the format to change, the case above would
    # stop seeing a revoked certificate and this one would not notice.
    my $brokendir = rel2abs(result_dir() . "/upki-broken-cache");
    my $filter = upki_write_cache($brokendir, upki_spki_hash(join("", @pubkey)),
                                  pack("H*", $log_hex));
    open($fh, '+<:raw', $filter) or die "$filter: $!";
    print $fh pack("C", 0xFF);          # not a format version it knows
    close($fh);

    my $brokentoml = rel2abs(result_dir() . "/upki-broken.toml");
    open($fh, '>', $brokentoml) or die "$brokentoml: $!";
    print $fh "cache-dir = '$brokendir'\n\n[revocation]\n"
        . "fetch-url = 'https://upki.rustls.dev/revocation/'\n";
    close($fh);

    (my $brokenescaped = $brokentoml) =~ s|\\|\\\\|g;
    my $brokenconf = rel2abs(result_dir() . "/upki-broken.cnf");
    open($fh, '>', $brokenconf) or die "$brokenconf: $!";
    print $fh "openssl_conf = openssl_init\n\n[openssl_init]\n"
        . "upki_section = upki_sect\n\n[upki_sect]\n"
        . "config = $brokenescaped\n";
    close($fh);

    $ENV{OPENSSL_CONF} = $brokenconf;
    my $brokenerr = "upki-broken.err";
    my $brokenok = run(app(["openssl", "verify", "-purpose", "sslserver",
                            "-trusted", srctop_file(@certspath, "$issuer.pem"),
                            srctop_file(@certspath, "$ee.pem")],
                           stderr => $brokenerr));
    open($fh, '<', $brokenerr) or die "$brokenerr: $!";
    my $brokenout = do { local $/; <$fh> };
    close($fh);

    ok($brokenok && $brokenout !~ /certificate revoked/,
       "a chain is not revoked by revocation data that cannot be parsed")
        or diag($brokenout);
}
}
