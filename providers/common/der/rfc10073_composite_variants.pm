#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Lists the RFC 10073 composite variants for the templates that generate the
# per-variant provider code. The list comes from rfc10073_composite.asn1: every
# "id-..." OID declared there is one variant. All other data about a variant
# lives in the table in rfc10073_composite_codecs.c, which the generated code
# finds by algorithm name at run time.

package rfc10073_composite_variants;

use strict;
use warnings;
use File::Spec::Functions qw(catfile);

use Exporter qw(import);
our @EXPORT_OK = qw(variants);

# Returns a list of hash references, one per variant, with the keys:
#   id    the C identifier, for example mldsa44_rsa2048_pss_sha256
#   name  the algorithm name, for example ML-DSA-44-RSA2048-PSS-SHA256
#   nid   the NID macro, for example NID_ML_DSA_44_RSA2048_PSS_SHA256
#   ln    the long name macro, for example LN_ML_DSA_44_RSA2048_PSS_SHA256
sub variants {
    my ($sourcedir) = @_;
    my $file = catfile($sourcedir, 'providers', 'common', 'der',
                       'rfc10073_composite.asn1');
    my @variants;

    open(my $fh, '<', $file) or die "Can't open $file: $!";
    while (my $line = <$fh>) {
        next unless $line =~ /^id-(\S+)\s+OBJECT\s+IDENTIFIER/;
        my $leaf = $1;

        (my $id = $leaf) =~ tr/-/_/;
        (my $name = uc $leaf) =~ s/^MLDSA(\d+)/ML-DSA-$1/;
        (my $macro = uc $id) =~ s/^MLDSA(\d+)/ML_DSA_$1/;

        push @variants, { id => $id,
                          name => $name,
                          nid => "NID_$macro",
                          ln => "LN_$macro" };
    }
    close($fh);
    die "No composite variants found in $file" unless @variants;
    return @variants;
}

1;
