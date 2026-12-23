#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# The FIPS provider must depend on the C library alone.  The UPKI library
# is not part of the module and is not covered by what fipsinstall signs,
# so a dependency on it would move an unverified component into the
# module.  The build keeps it out by giving it a variable of its own that
# reaches the libraries and the programs but not a module linking
# libfips.a; this is the check that it stays out.

use strict;
use warnings;

use OpenSSL::Test qw/:DEFAULT bldtop_dir bldtop_file srctop_dir/;
use OpenSSL::Test::Utils;

BEGIN {
    setup("test_upki_fips_deps");
}
use lib srctop_dir('Configurations');
use lib bldtop_dir('.');
use platform;

plan skip_all => "UPKI is not supported in this build" if disabled("upki");
plan skip_all => "FIPS module is not built" if disabled("fips");
plan skip_all => "No tool to read dynamic dependencies on $^O"
    if $^O eq "MSWin32" || $^O eq "VMS";

my $module = bldtop_file("providers", platform->dso("fips"));
plan skip_all => "$module was not built" unless -f $module;

# objdump covers ELF and PE, otool covers Mach-O.  Neither being there is
# not a failure: the point of the case is to notice a dependency that
# appears, and a machine that cannot look says nothing either way.
my $deps;
foreach my $cmd ("objdump -p \"$module\"", "otool -L \"$module\"") {
    my $out = `$cmd 2>/dev/null`;
    if ($? == 0 && $out ne "") {
        $deps = $out;
        last;
    }
}
plan skip_all => "Neither objdump nor otool could read $module"
    unless defined $deps;

plan tests => 2;

# The tool ran and said something about the module, so a search of its
# output means what it says.
ok($deps =~ /\bNEEDED\b|\bDLL Name\b|\.dylib|\.so/,
   "the dependencies of the FIPS module could be read")
    or diag($deps);

ok($deps !~ /upki/i, "the FIPS module does not depend on the UPKI library")
    or diag($deps);
