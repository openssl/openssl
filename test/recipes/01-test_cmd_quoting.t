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

setup("test_cmd_quoting");

plan tests => 3;

my $subject = '/C=AU/ST=QLD/CN=SSLeay\/rsa test cert';
my $path = 'C:\Program Files\bin';
my $bs = "\\";
my @args = ($subject, $path, $path . $bs, 'a\"b', 'dir' . $bs, '');
my @input = @args;
my @quoted;

# Exercise the Windows formatter even on other platforms.
{
    local $^O = 'MSWin32';
    @quoted = fixup_cmd_elements(@input);
}
is_deeply(\@quoted, [qq{"$subject"}, qq{"$path"}, qq{"$path$bs$bs"},
                     '"a' . ($bs x 3) . '"b"', 'dir' . $bs, '""'],
          "Windows argument quoting");
is_deeply(\@input, \@args, "Windows quoting leaves the arguments unchanged");

SKIP: {
    skip "VMS uses a different command syntax", 1 if $^O eq 'VMS';

    my $perl = $^X;
    my @received = run(cmd([fixup_cmd($perl), '-le', 'print for @ARGV',
                            '--', @args]), capture => 1);
    chomp @received;
    is_deeply(\@received, \@args, "Arguments survive the command wrapper");
}
