#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Run sslapitest with the client permuting its ClientHello extensions. This is
# separate from 90-test_sslapi.t to allow the two to run in parallel.

use strict;
use warnings;

use File::Temp qw(tempfile);
use OpenSSL::Test qw/:DEFAULT srctop_file srctop_dir/;
use OpenSSL::Test::Utils;

setup("test_sslapi_permute");

plan skip_all => "No TLS/SSL protocols are supported by this OpenSSL build"
    if alldisabled(available_protocols("tls"));

plan tests => 1;

(undef, my $tmpfilename) = tempfile();

my $datadir = srctop_dir("test", "recipes", "90-test_sslapi_data");

ok(run(test(["sslapitest", srctop_dir("test", "certs"),
             srctop_file("test", "recipes", "90-test_sslapi_data",
                         "passwd.txt"),
             $tmpfilename, "default",
             srctop_file("test", "default.cnf"),
             srctop_file("test", "recipes", "90-test_sslapi_data",
                         "dhparams.pem"),
             $datadir, "permute"])),
   "running sslapitest with permuted extensions");

unlink $tmpfilename;
