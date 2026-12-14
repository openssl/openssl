#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Create the keys a FIPS rules table needs.
#
#   util/mk-fips-rules-keys.pl [--openssl=ARG]... test/fips-rules/rsa.txt
#
# Not run by the build or the test suite.  Run it by hand after adding a
# probe to a table in test/fips-rules: it creates, in test/fips-rules/keys,
# every key the table needs that is not there yet.  Commit the new keys.
# The test suite (test/recipes/30-test_fips_rules.t) then uses them.
#
# Each --openssl gives one word of the command that runs the openssl
# application (default: openssl).  For example, in a build directory:
#
#   util/mk-fips-rules-keys.pl --openssl=util/wrap.pl --openssl=apps/openssl \
#       test/fips-rules/rsa.txt

use strict;
use warnings;

use File::Basename qw(dirname);
use File::Spec::Functions qw(catdir);
use FindBin;
use lib "$FindBin::Bin/perl";

use Getopt::Long;
use OpenSSL::FIPSRules qw(make_keys);

my @openssl;
GetOptions('openssl=s' => \@openssl)
    or die "usage: $0 [--openssl=ARG]... RULES\n";
my $rules = shift;
die "usage: $0 [--openssl=ARG]... RULES\n" unless defined $rules;
@openssl = ('openssl') unless @openssl;

my @made = make_keys(rules => $rules,
                     keys => catdir(dirname($rules), 'keys'),
                     run_openssl => sub { system(@openssl, @_) == 0 });
print "created $_\n" foreach @made;
print "all keys present\n" unless @made;
