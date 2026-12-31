#! /usr/bin/env perl
# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

use strict;
use warnings;
use OpenSSL::Test;
use OpenSSL::Util::Pod qw(man3_section_order_errors);

setup("test_man3_order");
plan tests => 8;

sub errors {
    my $pod = join("", map { "=head1 $_\n\nText.\n\n" } @_);

    return [man3_section_order_errors($pod)];
}

is_deeply(errors("NOTES", "RETURN VALUES", "EXAMPLES", "SEE ALSO", "HISTORY"),
          [], "NOTES before RETURN VALUES");
is_deeply(errors("RETURN VALUES", "NOTES", "HISTORY"),
          [], "NOTES after RETURN VALUES with optional sections missing");
is_deeply(errors("RETURN VALUES", "HISTORY", "EXAMPLES"),
          ["EXAMPLES should appear before HISTORY section"],
          "missing SEE ALSO does not hide misplaced EXAMPLES");
is_deeply(errors("SEE  ALSO", "RETURN VALUES"),
          ["RETURN VALUES should appear before SEE ALSO section"],
          "repeated spaces and missing EXAMPLES");
is_deeply(errors("EXAMPLES", "RETURN\tVALUES"),
          ["RETURN VALUES should appear before EXAMPLES section"],
          "tab between heading words");
is_deeply(errors("RETURN VALUES", "SEE ALSO", "NOTES"),
          ["NOTES should appear before SEE ALSO section"],
          "NOTES must precede SEE ALSO");
is_deeply(errors("RETURN VALUES", "HISTORY", "NOTES ON USAGE"),
          [], "match whole headings only");
is_deeply(errors("RETURN VALUES", "HISTORY", "EXAMPLES", "SEE ALSO"),
          ["EXAMPLES should appear before HISTORY section",
           "SEE ALSO should appear before HISTORY section"],
          "keep the highest position after a misplaced heading");
