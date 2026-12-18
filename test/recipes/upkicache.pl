#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Build a UPKI revocation cache that marks a certificate revoked, so that
# the UPKI revocation check can be tested without fetching anything.
#
# The UPKI library reads two kinds of file from <cache-dir>/revocation: an
# index naming the filter files, and the filters themselves, which are
# Mozilla CRLite clubcard filters.  Building a clubcard filter normally
# means solving a ribbon filter, but the format has a degenerate case that
# does not: a block whose serials are all revoked is written as an
# "inverted" block with no rows at all.  That is enough here, and it is
# why this can be a few lines of pack().
#
# Marking every serial of an issuer revoked is of course a blunt
# instrument: such a cache cannot also be used for a not-revoked case.
#
# The formats are version 4 of the clubcard filter and version 1 of the
# index ("upkiidx1").  Both are the UPKI library's own, so this will need
# revisiting if it changes them; that is deliberate, as a test failure
# here is the warning that a release has changed the cache format.

use strict;
use warnings;

use MIME::Base64;
use Digest::SHA qw/sha256/;
use File::Path qw/make_path/;

# The SHA-256 of a certificate's SubjectPublicKeyInfo, which is how the
# UPKI library names the issuer a filter block belongs to.
sub upki_spki_hash {
    my ($pubkey_pem) = @_;
    my $b64 = join("", grep { !/-----/ } split(/\R/, $pubkey_pem));

    return sha256(decode_base64($b64));
}

# Write a cache under $dir marking every certificate issued by the owner
# of $spki_hash revoked, for certificates logged to CT log $log_id.
sub upki_write_cache {
    my ($dir, $spki_hash, $log_id) = @_;

    die "SPKI hash must be 32 bytes\n" unless length($spki_hash) == 32;
    die "log id must be 32 bytes\n" unless length($log_id) == 32;

    my $revdir = "$dir/revocation";
    make_path($revdir);

    # The timestamps are built from 32 bit halves: a Perl without 64 bit
    # integers has neither the "Q" pack format nor the literals.
    #
    # Covering all of time keeps the timestamp of the certificate's SCT
    # out of this.
    my $min = pack("N2", 0, 0);
    my $max = pack("N2", 0xFFFFFFFF, 0xFFFFFFFF);

    my $filter = pack("CC", 4, 0);          # version, reserved
    $filter .= pack("n", 1);                # one coverage entry
    $filter .= $log_id . $min . $max;
    $filter .= pack("N", 1);                # one block
    $filter .= $spki_hash;                  # which issuer it is for
    $filter .= pack("N", 0);                # approximate filter rows
    $filter .= pack("C", 0);                # approximate filter rank
    $filter .= pack("N", 0);                # approximate filter offset
    $filter .= pack("N", 0);                # exact filter rows
    $filter .= pack("N", 0);                # exact filter offset
    $filter .= pack("C", 1);                # inverted: all serials revoked
    $filter .= pack("n", 0);                # no exceptions
    $filter .= pack("C", 0);                # highest rank, so no columns
    $filter .= pack("N", 0);                # no exact filter rows either

    my $name = "filter";
    open(my $fh, '>:raw', "$revdir/$name") or die "$revdir/$name: $!";
    print $fh $filter;
    close($fh);

    # The index holds a table of filter file names followed by a
    # directory of CT logs, each naming the stretch of entries that
    # covers it.  With one filter and one log the offset is just the
    # size of everything before the entries.
    my $index = "upkiidx1";
    $index .= pack("n", 1);                 # one filter
    $index .= pack("N", 1);                 # one log
    $index .= pack("a32", $name);           # its name, NUL padded
    $index .= $log_id . pack("N2", 0, 8 + 2 + 4 + 32 + 32 + 8 + 2)
        . pack("n", 1);
    $index .= pack("n", 0) . $min . $max;

    open($fh, '>:raw', "$revdir/index.bin") or die "$revdir/index.bin: $!";
    print $fh $index;
    close($fh);

    return "$revdir/$name";
}

1;
