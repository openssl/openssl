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

setup("test_internal_upki");

plan skip_all => "UPKI is not supported in this build"
    if disabled("upki");

plan tests => 3;

require_ok(srctop_file('test', 'recipes', 'upkicache.pl'));

my $toml = srctop_file("test", "upki-config.toml");

# The configuration file has to name the UPKI configuration file by an
# absolute path, so it is generated here rather than kept with the other
# test data.  Backslashes are escaped for the benefit of Windows.
my $escaped = $toml;
$escaped =~ s|\\|\\\\|g;

my $cnf = "upki-generated.cnf";
open(my $fh, '>', $cnf) or die "Could not write $cnf: $!";
print $fh <<"CONFIGEND";
openssl_conf = openssl_init

[openssl_init]
upki_section = upki_sect

[upki_sect]
config = $escaped
CONFIGEND
close($fh);

# One of the tests checks the behaviour when libupki is left to find a
# configuration file itself.  Point the places it searches at an empty
# directory so that the result does not depend on whatever UPKI
# configuration the machine running the tests happens to have.
my $empty = result_dir() . "/upki-empty-home";
make_path($empty);
$ENV{HOME} = $empty;
$ENV{XDG_CONFIG_HOME} = $empty;
$ENV{XDG_CACHE_HOME} = $empty;

# One test verifies a chain with the revocation checking function
# replaced, so the default library context needs a UPKI configuration
# naming a cache that holds the end entity certificate revoked.  That
# cache is built here; embeddedSCTs1.pem carries an SCT, which is how
# the UPKI library finds revocation data for a certificate.
my $ee = srctop_file("test", "certs", "embeddedSCTs1.pem");
my $issuer = srctop_file("test", "certs", "embeddedSCTs1_issuer.pem");

my @pubkey = run(app(["openssl", "x509", "-noout", "-pubkey", "-in", $issuer]),
                 capture => 1);
my @text = run(app(["openssl", "x509", "-noout", "-text", "-in", $ee]),
               capture => 1);

my $log_hex = "";
for (my $i = 0; $i < @text; $i++) {
    next unless $text[$i] =~ /Log ID\s*:\s*([0-9A-Fa-f:]+)/;
    $log_hex = $1;
    $log_hex .= $1 if $text[$i + 1] =~ /^\s+([0-9A-Fa-f:]+)\s*$/;
    last;
}
$log_hex =~ s/://g;

SKIP: {
    skip "could not read the CT log id out of embeddedSCTs1.pem", 2
        if length($log_hex) != 64;

    my $cachedir = rel2abs(result_dir() . "/upki-revoked-cache");
    upki_write_cache($cachedir, upki_spki_hash(join("", @pubkey)),
                     pack("H*", $log_hex));

    # A backslash is an escape in a TOML basic string and is dropped by
    # the OpenSSL configuration file reader, so a Windows path needs a
    # TOML literal string and doubling for the OpenSSL configuration.
    my $revtoml = rel2abs(result_dir() . "/upki-revoked.toml");
    open($fh, '>', $revtoml) or die "$revtoml: $!";
    print $fh "cache-dir = '$cachedir'\n\n[revocation]\n"
        . "fetch-url = 'https://upki.rustls.dev/revocation/'\n";
    close($fh);

    (my $revescaped = $revtoml) =~ s|\\|\\\\|g;
    my $revcnf = "upki-revoked.cnf";
    open($fh, '>', $revcnf) or die "$revcnf: $!";
    print $fh "openssl_conf = openssl_init\n\n[openssl_init]\n"
        . "upki_section = upki_sect\n\n[upki_sect]\nconfig = $revescaped\n";
    close($fh);

    # The same cache, with the UPKI check deactivated, so that a chain
    # known to be revoked goes unnoticed until something asks for the
    # check.
    my $offcnf = "upki-off.cnf";
    open($fh, '>', $offcnf) or die "$offcnf: $!";
    print $fh "openssl_conf = openssl_init\n\n[openssl_init]\n"
        . "upki_section = upki_sect\n\n[upki_sect]\nactivate = no\n"
        . "config = $revescaped\n";
    close($fh);

    # A second cache, with its filter corrupted, so that the UPKI library
    # can be asked something it has no answer to.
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

    # A third cache, left empty, for the installation that has fetched no
    # revocation data.
    my $emptydir = rel2abs(result_dir() . "/upki-empty-cache");
    make_path("$emptydir/revocation");
    my $emptytoml = rel2abs(result_dir() . "/upki-empty.toml");
    open($fh, '>', $emptytoml) or die "$emptytoml: $!";
    print $fh "cache-dir = '$emptydir'\n\n[revocation]\n"
        . "fetch-url = 'https://upki.rustls.dev/revocation/'\n";
    close($fh);

    local $ENV{OPENSSL_CONF} = rel2abs($revcnf);

    ok(run(test(["upki_internal_test",
                 $cnf,
                 srctop_file("test", "upki-bad.cnf"),
                 srctop_file("test", "upki-badpath.cnf"),
                 srctop_file("test", "upki-badactivate.cnf"),
                 $toml,
                 $ee,
                 $issuer,
                 $brokentoml,
                 $emptytoml,
                 $offcnf,
                 srctop_file("test", "upki-badpath-off.cnf")])),
       "running upki_internal_test");

    # A configuration file the UPKI library finds for itself and refuses
    # must not pass for "no UPKI here".  Run separately: the search is
    # made once per library context and the other cases need it to
    # succeed.
    my $brokenhome = rel2abs(result_dir() . "/upki-broken-home");
    make_path("$brokenhome/upki");
    open($fh, '>', "$brokenhome/upki/config.toml") or die "$brokenhome: $!";
    print $fh "this is not a UPKI configuration {{{\n";
    close($fh);

    # An OpenSSL configuration that names no UPKI configuration file, so
    # that the UPKI library is left to search for one.
    my $plaincnf = rel2abs(result_dir() . "/upki-plain.cnf");
    open($fh, '>', $plaincnf) or die "$plaincnf: $!";
    print $fh "openssl_conf = openssl_init\n\n[openssl_init]\n";
    close($fh);

    local $ENV{HOME} = $brokenhome;
    local $ENV{XDG_CONFIG_HOME} = $brokenhome;
    local $ENV{OPENSSL_CONF} = $plaincnf;
    local $ENV{OSSL_TEST_UPKI_BROKEN_SEARCH} = "1";

    ok(run(test(["upki_internal_test",
                 $cnf,
                 srctop_file("test", "upki-bad.cnf"),
                 srctop_file("test", "upki-badpath.cnf"),
                 srctop_file("test", "upki-badactivate.cnf"),
                 $toml,
                 $ee,
                 $issuer,
                 $brokentoml,
                 $emptytoml,
                 $offcnf,
                 srctop_file("test", "upki-badpath-off.cnf")])),
       "running upki_internal_test with an unloadable UPKI configuration");
}
