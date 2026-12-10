#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;
use Cwd qw(abs_path);
use File::Temp qw(tempfile);
use OpenSSL::Test qw/:DEFAULT cmdstr srctop_file bldtop_dir/;
use OpenSSL::Test::Utils;
use TLSProxy::Proxy;

setup("test_tls13keysharelearning");
plan skip_all => "TLSProxy needs sockets, modules and EC"
    if $^O eq "VMS" || disabled("sock") || disabled("module") || disabled("ec");
$ENV{OPENSSL_MODULES} = abs_path(bldtop_dir("test"));
plan tests => 3;

SKIP: {
    skip "TLS 1.3 is disabled", 1 if disabled("tls1_3");
    subtest "TLS 1.3 offers a share for the previously negotiated group" => sub { check_shares(0, 0) };
}
SKIP: {
    skip "DTLS 1.3 is disabled", 1 if disabled("dtls1_3");
    skip "DTLSProxy does not work on Windows", 1 if $^O eq "MSWin32";
    subtest "DTLS 1.3 offers a share for the previously negotiated group" => sub { check_shares(1, 0) };
}
SKIP: {
    skip "ECH with X25519 needs TLS 1.3, ECH and ECX", 1
        if disabled("tls1_3") || disabled("ech") || disabled("ecx");
    subtest "ECH offers a share for the previously negotiated group in the outer ClientHello" => sub { check_shares(0, 1) };
}

use constant { P_256 => 0x17, P_384 => 0x18, P_521 => 0x19 };

sub check_shares
{
    my ($dtls, $ech) = @_;
    my $cert = srctop_file("apps", "server.pem");
    my $clientflags = '-groups "*P-256:P-384:P-521"';
    my $serverflags = '-groups "P-384"';
    my $grease = !$dtls && !$ech;
    $clientflags .= " -grease" if $grease;

    if ($ech) {
        my $pem = srctop_file("test", "certs", "echdir", "ech-eg.pem");
        open my $fh, "<", $pem or die "Cannot read $pem: $!";
        my $config = "";
        while (<$fh>) {
            next unless /^-----BEGIN ECHCONFIG/ .. /^-----END ECHCONFIG/;
            next if /^-----/;
            chomp;
            $config .= $_;
        }
        close $fh;
        $cert = srctop_file("test", "certs", "echserver.pem");
        my $key = srctop_file("test", "certs", "echserver.key");
        $serverflags .= " -key $key -key2 $key -ech_key $pem";
        # TLSProxy's test digest cannot verify the CA signature. Trust the leaf.
        $clientflags .= " -servername server.example -partial_chain -CAfile $cert -ech_config_list $config";
    }
    my @args = (undef, cmdstr(app(["openssl"]), display => 1), $cert,
                (!$ENV{HARNESS_ACTIVE} || $ENV{HARNESS_VERBOSE}), have_IPv6());
    my $proxy = $dtls ? TLSProxy::Proxy->new_dtls(@args) : TLSProxy::Proxy->new(@args);
    my (undef, $session) = tempfile(UNLINK => 1);
    my $configured = [P_256];
    my @visits = (["-keyshare_learning -sess_out", $configured]);
    push @visits, ["-sess_in", $configured] unless $dtls || $ech;
    push @visits, ["-keyshare_learning -sess_in", [P_384]];
    for my $visit (@visits) {
        my ($flags, $expected) = @$visit;
        my $saving = $flags =~ /-sess_out$/;
        $proxy->clear();
        $proxy->sessionfile($session) if $saving;
        $proxy->clientflags(qq{$clientflags $flags "$session"});
        $proxy->serverflags($serverflags);
        my $started = $proxy->start();
        plan skip_all => "Cannot open proxy socket" unless $proxy->proxy_port();
        ok($started && TLSProxy::Message->success(), "handshake completes with $flags");
        like($proxy->clientoutput(), qr/^ECH: success:/m, "ECH accepted") if $ech;
        next if $saving && ($dtls || $ech);
        my @hellos = grep { $_->mt == TLSProxy::Message::MT_CLIENT_HELLO } @{$proxy->message_list};
        is(scalar @hellos, $expected->[0] == P_256 ? 2 : 1, "ClientHello count with $flags") unless $dtls;
        my $ext = $hellos[0]->extension_data;
        my @groups = unpack("x2n*", $ext->{TLSProxy::Message::EXT_SUPPORTED_GROUPS});
        my $entries = substr($ext->{TLSProxy::Message::EXT_KEY_SHARE}, 2);
        my @shares;
        while (length($entries) >= 4) {
            my ($group, $len) = unpack("nn", $entries);
            push @shares, $group;
            $entries = substr($entries, 4 + $len);
        }
        if ($grease) {
            my $id = shift @groups;
            ok(grep($_ == $id, map { 0x0a0a + 0x1010 * $_ } 0 .. 15), "GREASE group");
            is(shift @shares, $id, "GREASE share precedes real shares");
        }
        is_deeply(\@groups, [P_256, P_384, P_521], "configured supported_groups order");
        is_deeply(\@shares, $expected, "initial key shares with $flags");
    }
}
