#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use OpenSSL::Test;

setup("test_fxn_cross_bn");

plan tests => 2;

ok(run(test(["fxn_cross_bn_test"])), "running fxn_cross_bn_test");

{
    # Mask AVX512_IFMA and AVX-IFMA, so that OSSL_FXN_mod_exp_mont_x2() takes
    # its fallback where it would otherwise use the dual RSAZ kernel.  Other
    # processors ignore the variable.
    local $ENV{OPENSSL_ia32cap} = ":~0x200000:~0x0080000000000000:~0:~0";
    ok(run(test(["fxn_cross_bn_test", "-test", "test_mod_exp_mont_cross_bn"])),
       "running fxn_cross_bn_test without IFMA");
}
