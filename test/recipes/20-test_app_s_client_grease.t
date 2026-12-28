#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Test that s_client sends GREASE values unless told not to.

use strict;
use warnings;

use IPC::Open3;
use OpenSSL::Test qw/:DEFAULT result_file srctop_file bldtop_file/;
use OpenSSL::Test::Utils;

my $test_name = "test_app_s_client_grease";
setup($test_name);

plan skip_all => "$test_name needs sock enabled"
    if disabled("sock");
plan skip_all => "$test_name needs ssl-trace enabled"
    if disabled("ssl-trace");
plan skip_all => "$test_name needs TLSv1.3 enabled"
    if disabled("tls1_3") || (disabled("ec") && disabled("dh"));
plan skip_all => "$test_name is not available on Windows or VMS"
    if $^O =~ /^(VMS|MSWin32|msys)$/;

plan tests => 2;

my $shlib_wrap   = bldtop_file("util", "wrap.pl");
my $apps_openssl = bldtop_file("apps", "openssl");
my $server_pem   = srctop_file("test", "certs", "servercert.pem");
my $server_key   = srctop_file("test", "certs", "serverkey.pem");
my $tracefile    = result_file("s_client-trace.txt");

# Run a handshake with the given s_client options. Returns the extension types in
# the ClientHello, or nothing if the handshake does not complete.
sub get_extension_types
{
    my @options = @_;
    my @types = ();
    my $connected = 0;

    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm 60;

        my @s_server_cmd = ("s_server", "-accept", "0", "-naccept", "1",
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

        my @s_client_cmd = ("s_client", "-tls1_3", @options,
                            "-trace", "-msgfile", $tracefile,
                            "-connect", "localhost:$server_port");
        my $s_client_pid = open3(my $s_client_i, my $s_client_o, undef,
                                 $shlib_wrap, $apps_openssl, @s_client_cmd);
        print $s_client_i "Q\n";
        $connected = grep { /^New, TLSv1\.3, Cipher is TLS_/ } <$s_client_o>;
        waitpid($s_client_pid, 0);
        kill 'HUP', $s_server_pid if kill 0, $s_server_pid;
        waitpid($s_server_pid, 0);
        alarm 0;
    };
    die $@ if $@ && $@ ne "timeout\n";
    print("TIMEOUT: @options timed out\n") if $@;
    return () unless $connected;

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

    return @types;
}

# RFC 8701 GREASE extension types are 0x?A?A
sub count_grease
{
    return scalar grep { ($_ & 0x0f0f) == 0x0a0a && ($_ >> 8) == ($_ & 0xff) }
        @_;
}

my @default = get_extension_types();
ok(count_grease(@default) == 2, "s_client sends GREASE extensions by default");

my @no_grease = get_extension_types("-no-grease");
ok(@no_grease > 0 && count_grease(@no_grease) == 0,
   "s_client -no-grease sends no GREASE extensions");
