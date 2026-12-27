#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use File::Spec;
use OpenSSL::Test::Simple;

$ENV{OPENSSL_CONF} = File::Spec->devnull();

simple_test("test_provider_conf_oom", "provider_conf_oom_test");
