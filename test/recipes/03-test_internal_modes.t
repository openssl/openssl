#! /usr/bin/env perl
# Copyright 2015-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use OpenSSL::Test qw/:DEFAULT/;
use OpenSSL::Test::Utils;

setup("test_internal_modes");
plan tests => 2;

ok(run(test(["modes_internal_test"])), "internal modes");

SKIP: {
    config("target"); # Load the target configuration.
    skip "x86_64 assembly is not enabled", 1
        if disabled("asm")
        || ($configdata::target{asm_arch} // "") ne "x86_64";

    local $ENV{OPENSSL_ia32cap} = ":~0x20000000000:~0x0:~0x0:~0x0";
    ok(run(test(["modes_internal_test", "-test", "test_aesni_gcm_bulk"])),
        "AES-NI GCM without VAES");
}
