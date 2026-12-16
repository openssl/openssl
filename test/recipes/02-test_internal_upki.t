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
use OpenSSL::Test qw/:DEFAULT srctop_file result_dir/;
use OpenSSL::Test::Utils;

setup("test_internal_upki");

plan skip_all => "UPKI is not supported in this build"
    if disabled("upki");

plan tests => 1;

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

ok(run(test(["upki_internal_test",
             $cnf,
             srctop_file("test", "upki-bad.cnf"),
             srctop_file("test", "upki-badpath.cnf"),
             srctop_file("test", "upki-badactivate.cnf"),
             $toml])),
   "running upki_internal_test");
