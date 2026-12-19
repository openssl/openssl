#! /usr/bin/env perl
# Copyright 2023-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use OpenSSL::Test qw(:DEFAULT srctop_file);
use OpenSSL::Test::Utils;

setup("test_asn1_parse");

plan tests => 9;

$ENV{OPENSSL_CONF} = srctop_file("test", "test_asn1_parse.cnf");

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:1.2.3.4.1']))));

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:1.2.3.4.2']))));

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:1.2.3.4.3']))));

my @out = run(app(([ 'openssl', 'asn1parse',
                     '-genstr', 'OID:1.2.3.4.4'])), capture => 1);
ok(scalar(grep(/:OID Name$/, @out)) == 1,
   "trimmed unquoted OID long name matches");

@out = run(app(([ 'openssl', 'asn1parse',
                  '-genstr', 'OID:1.2.3.4.5'])), capture => 1);
ok(scalar(grep(/:e$/, @out)) == 1,
   "trimmed quoted single-char OID long name matches");

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:OID Name']))));

ok(run(app(([ 'openssl', 'asn1parse',
              '-genstr', 'OID:e']))));

{
    my $bad_cnf = "bad_oid.cnf";
    open(my $fh, ">", $bad_cnf) or die "Cannot open $bad_cnf: $!";
    print $fh <<'EOF';
openssl_conf = openssl_init
config_diagnostics = 1

[openssl_init]
oid_section = oids

[oids]
testoid_bad = "         ",1.2.3.4.6
EOF
    close($fh);

    local $ENV{OPENSSL_CONF} = $bad_cnf;
    ok(!run(app(([ 'openssl', 'asn1parse',
                   '-genstr', 'OID:1.2.3.4.6']))),
       "reject whitespace-only OID long name");
}

ok(run(app(([ 'openssl', 'asn1parse',
              '-genconf', srctop_file("test", "test_asn1_genconf.cnf")]))));
