#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;
use OpenSSL::Test;
use OpenSSL::Util qw(fixup_cmd fixup_cmd_elements);

setup("test_unix_cmd_quoting");

plan skip_all => "Unix shell quoting only" if $^O eq 'MSWin32' || $^O eq 'VMS';
plan tests => 2;

my @args = ("O'Brien", "Pat O'Brien", "O'Brien O'Neill", "Pat Jones", "",
            "`echo`", "Pat`echo`Jones");
my @input = @args;
fixup_cmd_elements(@input);
is_deeply(\@input, \@args, "Quoting leaves the arguments unchanged");

my $perl = $^X;
my @received = run(cmd([fixup_cmd($perl), '-le', 'print for @ARGV',
                        '--', @args]), capture => 1);
chomp @received;
is_deeply(\@received, \@args, "Apostrophes and backticks survive the command wrapper");
