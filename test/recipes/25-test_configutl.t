#! /usr/bin/env perl
# Copyright 2020-2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html


use strict;
use warnings;

use File::Path 2.00 qw(mkpath rmtree);
use File::Spec;
use OpenSSL::Test::Utils;
use OpenSSL::Test qw/:DEFAULT data_dir result_dir result_file srctop_file/;

setup("test_configutl");

my @tests = qw(escapes.cnf
leading-and-trailing-whitespace.cnf
order.cnf
variables.cnf);

push @tests, "includes.cnf" unless disabled("posix-io");

plan tests => 2 * (scalar(@tests)) + 3;

require_ok(srctop_file('test', 'recipes', 'tconversion.pl'));

delete $ENV{OPENSSL_CONF_INCLUDE};
indir data_dir() => sub {
    foreach my $file (@tests) {
        my $out = result_file("$file.got");
        ok(run(app(["openssl", "configutl", "-config", $file,
                    "-noheader", "-out", $out])));
        is(cmp_text($out, "$file-exp.out"), 0, "$file got/expected");
        unlink $out;
    }
};

# Regression test for #27300: entries in an included directory must be
# processed in bytewise filename order, not in readdir order.  The files are
# created in an order that differs from their bytewise order, so filesystems
# that return directory entries in creation order exercise the sorting.  The
# [order] section records the order in which the files are parsed and
# [winner] records the file that is parsed last.
SKIP: {
    skip "no POSIX IO support", 2 if disabled("posix-io");

    my @names = qw(case-30.cnf case-00.cnf case-70.conf
                   case-10.cnf case-50.conf case-20.cnf
                   case-60.cnf case-40.conf);
    my @sorted = sort @names;
    my $dir = result_dir("includes-order");

    mkpath(File::Spec->catdir($dir, "case.d"));
    write_file(File::Spec->catfile($dir, "main.cnf"), <<"EOF");
openssl_conf = openssl_init

.include ./case.d
EOF

    foreach my $name (@names) {
        my $key = key_for($name);

        write_file(File::Spec->catfile($dir, "case.d", $name), <<"EOF");
[order]
$key = present

[winner]
winner = $name
EOF
    }

    my $exp = File::Spec->rel2abs(result_file("includes-order-exp.out"));
    my $out = File::Spec->rel2abs(result_file("includes-order.got"));
    my $expected = "openssl_conf = openssl_init\n\n[order]\n";

    foreach my $name (@sorted) {
        $expected .= key_for($name) . " = present\n";
    }
    $expected .= "\n[winner]\nwinner = $sorted[-1]\n";
    write_file($exp, $expected);

    indir $dir => sub {
        ok(run(app(["openssl", "configutl", "-config", "main.cnf",
                    "-noheader", "-out", $out])));
    };
    is(cmp_text($out, $exp), 0, "directory include order got/expected");

    unlink $out, $exp;
    rmtree($dir);
}

sub key_for {
    my ($name) = @_;

    $name =~ s/\..*//;
    $name =~ s/-/_/g;
    return $name;
}

sub write_file {
    my ($path, $contents) = @_;

    open(my $fh, ">", $path) or die "Cannot open $path for writing: $!";
    print $fh $contents;
    close($fh) or die "Cannot close $path: $!";
}
