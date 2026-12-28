#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Test the s_client options that change the ClientHello.

use strict;
use warnings;

use IPC::Open3;
use OpenSSL::Test qw/:DEFAULT result_file srctop_file bldtop_file/;
use OpenSSL::Test::Utils;

my $test_name = "test_app_s_client_hello";
setup($test_name);

plan skip_all => "$test_name needs sock enabled"
    if disabled("sock");
plan skip_all => "$test_name needs ssl-trace enabled"
    if disabled("ssl-trace");
plan skip_all => "$test_name needs TLSv1.3 enabled"
    if disabled("tls1_3") || (disabled("ec") && disabled("dh"));
plan skip_all => "$test_name is not available on Windows or VMS"
    if $^O =~ /^(VMS|MSWin32|msys)$/;

plan tests => 5;

my $shlib_wrap   = bldtop_file("util", "wrap.pl");
my $apps_openssl = bldtop_file("apps", "openssl");
my $server_pem   = srctop_file("test", "certs", "servercert.pem");
my $server_key   = srctop_file("test", "certs", "serverkey.pem");
my $tracefile    = result_file("s_client-trace.txt");
my @failed_seeds = ();

# Run $count handshakes with the given s_client options. Returns, for each one
# that completes, the ClientHello extension types in the order sent. Adds the
# seeds printed for those that fail to @failed_seeds.
sub get_extension_orders
{
    my ($count, @options) = @_;
    my @orders = ();

    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm 60;

        my @s_server_cmd = ("s_server", "-accept", "0", "-naccept", $count,
                            "-cert", $server_pem, "-key", $server_key);
        my $s_server_pid = open3(my $s_server_i, my $s_server_o, undef,
                                 $shlib_wrap, $apps_openssl, @s_server_cmd);

        # Figure out what port it is listening on
        my $server_port = "0";
        while (<$s_server_o>) {
            print($_);
            if (/^ACCEPT \S+?:(\d+)/) {
                $server_port = $1;
                last;
            }
        }

        for (1 .. $count) {
            my @s_client_cmd = ("s_client", "-tls1_3", @options,
                                "-trace", "-msgfile", $tracefile,
                                "-connect", "localhost:$server_port");
            my $s_client_pid = open3(my $s_client_i, my $s_client_o, undef,
                                     $shlib_wrap, $apps_openssl,
                                     @s_client_cmd);
            print $s_client_i "Q\n";
            my @output = <$s_client_o>;
            my $connected = grep { /^New, TLSv1\.3, Cipher is TLS_/ } @output;
            waitpid($s_client_pid, 0);
            push @failed_seeds, map { /permutation seed: (\w+)/ ? $1 : () }
                @output;
            next unless $connected;

            my @types = ();
            my $in_client_hello = 0;
            open(my $fh, '<', $tracefile) or die "Can't open $tracefile: $!";
            while (<$fh>) {
                if (/^\s*(\w+), Length=\d+$/) {
                    last if $in_client_hello;
                    $in_client_hello = 1 if $1 eq "ClientHello";
                }
                push @types, $1
                    if $in_client_hello && /extension_type=.*\((\d+)\)/;
            }
            close($fh);
            print join(" ", @options, "extensions:", @types), "\n";
            push @orders, [@types];
        }

        kill 'HUP', $s_server_pid if kill 0, $s_server_pid;
        waitpid($s_server_pid, 0);
        alarm 0;
    };
    die $@ if $@ && $@ ne "timeout\n";
    print("TIMEOUT: @options timed out\n") if $@;

    return @orders;
}

# RFC 8701 GREASE extension types are 0x?A?A
sub count_grease
{
    return scalar grep { ($_ & 0x0f0f) == 0x0a0a && ($_ >> 8) == ($_ & 0xff) }
        @_;
}

sub count_distinct
{
    my %seen = map { join(",", @$_) => 1 } @_;

    return scalar keys %seen;
}

my @fixed = get_extension_orders(3, "-no-permute-extensions");
ok(@fixed == 3 && @{$fixed[0]} > 0 && count_distinct(@fixed) == 1,
   "s_client -no-permute-extensions sends a fixed extension order");

# There are at least five extensions, so the chance of the same order every time
# is less than 2^-96.
my @default = get_extension_orders(15);
ok(@default == 15 && count_distinct(@default) > 1
   && count_grease(@{$default[0]}) == 0,
   "s_client sends a random extension order and no GREASE by default");

my @grease = get_extension_orders(1, "-grease");
ok(@grease == 1 && count_grease(@{$grease[0]}) == 2,
   "s_client -grease sends GREASE extensions");

my @seeded = get_extension_orders(3, "-permute-seed", "1");
ok(@seeded == 3 && count_distinct(@seeded) == 1
   && count_distinct($seeded[0], $fixed[0]) == 2,
   "s_client -permute-seed sends the same permuted order every time");

# The server certificate is not trusted, so the handshake fails
@failed_seeds = ();
get_extension_orders(1, "-verify_return_error", "-permute-seed", "0x1234");
ok(@failed_seeds == 1 && $failed_seeds[0] eq "0x0000000000001234",
   "s_client prints the seed when the handshake fails");
