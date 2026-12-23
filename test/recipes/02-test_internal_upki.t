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

plan tests => 2;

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
    skip "could not read the CT log id out of embeddedSCTs1.pem", 1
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

    # A second cache, left empty, for the installation that has fetched
    # no revocation data.
    my $emptydir = rel2abs(result_dir() . "/upki-empty-cache");
    make_path("$emptydir/revocation");
    my $emptytoml = rel2abs(result_dir() . "/upki-empty.toml");
    open($fh, '>', $emptytoml) or die "$emptytoml: $!";
    print $fh "cache-dir = '$emptydir'\n\n[revocation]\n"
        . "fetch-url = 'https://upki.rustls.dev/revocation/'\n";
    close($fh);

    # A fourth cache directory, left empty like the one above but meant
    # to gain revocation data while the test runs, so that the probe
    # made after the retry interval can be seen to find it.
    my $appeardir = rel2abs(result_dir() . "/upki-appearing-cache");
    make_path("$appeardir/revocation");
    my $appeartoml = rel2abs(result_dir() . "/upki-appearing.toml");
    open($fh, '>', $appeartoml) or die "$appeartoml: $!";
    print $fh "cache-dir = '$appeardir'\n\n[revocation]\n"
        . "fetch-url = 'https://upki.rustls.dev/revocation/'\n";
    close($fh);

    local $ENV{OPENSSL_CONF} = rel2abs($revcnf);

    ok(run(test(["upki_internal_test",
                 $cnf,
                 $toml,
                 $ee,
                 $issuer,
                 $emptytoml,
                 $revtoml,
                 $appeartoml,
                 $appeardir,
                 $cachedir])),
       "running upki_internal_test");

}
