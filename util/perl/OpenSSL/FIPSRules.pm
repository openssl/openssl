# Copyright 2026 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the Apache License 2.0 (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

# Turn a FIPS rules table (see test/fips-rules/rsa.txt) into evp_test cases.
#
# generate_tests() is called by test/recipes/30-test_fips_rules.t on every
# test run.  It makes the signatures and ciphertexts afresh, with the
# default provider, but takes the keys from fixed files in a keys
# directory.  make_keys() creates the key files a table needs; only
# util/mk-fips-rules-keys.pl calls it, by hand, when a table changes.
#
# Both functions run the openssl application through a function the caller
# supplies, which takes the openssl arguments and returns true on success.
# The test recipe passes one that uses OpenSSL::Test::app(), so the
# application is found and run the way every other test runs it.

package OpenSSL::FIPSRules;

use strict;
use warnings;

use Exporter 'import';
our @EXPORT_OK = qw(read_rules make_keys generate_tests);

use Digest::SHA qw(sha256);
use File::Basename qw(basename);
use File::Spec::Functions qw(catfile);
use Math::BigInt;

# The value a case uses for the parameter its rule does not probe.
my %baseline = (modulus => '2048', exponent => '65537');

# The paddings each operation is tested with, unless a rule names some.
my %paddings = (
    verify  => [ qw(pkcs1 pss x931) ],
    sign    => [ qw(pkcs1) ],
    decrypt => [ qw(oaep) ],
);

# The evp_test failure each refusal point produces.
my %refusal = (
    'init'      => { verify  => 'DIGESTVERIFYINIT_ERROR',
                     sign    => 'DIGESTSIGNINIT_ERROR',
                     decrypt => 'KEYOP_INIT_ERROR' },
    'padding'   => { verify  => 'PKEY_CTRL_ERROR',
                     sign    => 'PKEY_CTRL_ERROR' },
    'operation' => { verify  => 'VERIFY_ERROR' },
);
# The order in which an operation reaches the refusal points.
my %stage_order = (init => 0, padding => 1, operation => 2);

# Signatures go through EVP_DigestSign/EVP_DigestVerify, the API an
# application uses for an approved signature: the FIPS provider does not
# report EVP_PKEY_verify() on a precomputed digest as approved.
my %evp_test_lines = (
    verify  => sub { ('DigestVerify = SHA256', "Key = $_[0]") },
    sign    => sub { ('DigestSign = SHA256', "Key = $_[0]") },
    decrypt => sub { ("Decrypt = $_[0]") },
);

my $message = "FIPS rules table test";
my $plaintext = pack('C*', 0 .. 15);

sub read_rules {
    my ($file) = @_;
    my (@rules, $rule);

    open my $fh, '<', $file or die "$file: $!\n";
    while (my $line = <$fh>) {
        $line =~ s/\s+$//;
        next if $line =~ /^#/;
        if ($line eq '') {
            push @rules, check_rule($rule, $file) if defined $rule;
            undef $rule;
            next;
        }
        my ($key, $value) = $line =~ /^(\w+)\s*=\s*(.*)$/
            or die "$file:$.: cannot parse: $line\n";
        $rule->{line} //= $.;
        $rule->{$key} = $value;
    }
    push @rules, check_rule($rule, $file) if defined $rule;
    close $fh;
    return @rules;
}

sub check_rule {
    my ($rule, $file) = @_;
    my $where = "$file:$rule->{line}";

    foreach (qw(Rule Source Operation Parameter Approved Probe RefusedAt)) {
        die "$where: $_ is missing\n" unless defined $rule->{$_};
    }
    die "$where: unknown Parameter $rule->{Parameter}\n"
        unless exists $baseline{$rule->{Parameter}};
    $rule->{operations} = [ split ' ', $rule->{Operation} ];
    foreach my $op (@{$rule->{operations}}) {
        die "$where: unknown Operation $op\n" unless exists $paddings{$op};
        die "$where: no known evp_test failure for $op refused at $rule->{RefusedAt}\n"
            unless exists $refusal{$rule->{RefusedAt}}->{$op};
    }
    $rule->{CheckOff} //= 'unapproved';
    die "$where: unknown CheckOff $rule->{CheckOff}\n"
        unless $rule->{CheckOff} =~ /^(unapproved|refused)$/;
    $rule->{paddings} = [ split ' ', $rule->{Padding} // '' ];
    $rule->{approved} = [ map { parse_term($_, $where) } split ' ', $rule->{Approved} ];
    $rule->{probes} = [ split ' ', $rule->{Probe} ];
    value($_, $where) foreach @{$rule->{probes}};
    return $rule;
}

# N, 2^P, 2^P+N or 2^P-N
sub value {
    my ($text, $where) = @_;

    if ($text =~ /^2\^(\d+)([+-]\d+)?$/) {
        my $value = Math::BigInt->new(2)->bpow($1);
        $value->badd(Math::BigInt->new($2)) if defined $2;
        return $value;
    }
    die "$where: not a value: $text\n" unless $text =~ /^\d+$/;
    return Math::BigInt->new($text);
}

# Returns a predicate for one term of an Approved list.
sub parse_term {
    my ($term, $where) = @_;

    if ($term =~ /^>=(.+)$/) {
        my $min = value($1, $where);
        return sub { $_[0] >= $min };
    }
    if ($term =~ /^(.+)\.\.(.+)$/) {
        my ($min, $max) = (value($1, $where), value($2, $where));
        return sub { $_[0] >= $min && $_[0] <= $max };
    }
    if ($term =~ /^(.+)\+(\d+)k$/) {
        my ($start, $step) = (value($1, $where), Math::BigInt->new($2));
        return sub { $_[0] >= $start && ($_[0] - $start) % $step == 0 };
    }
    my $exact = value($term, $where);
    return sub { $_[0] == $exact };
}

sub rule_applies {
    my ($rule, $op, $padding) = @_;

    return 0 unless grep { $_ eq $op } @{$rule->{operations}};
    return 1 unless @{$rule->{paddings}};
    return scalar grep { $_ eq $padding } @{$rule->{paddings}};
}

sub make_cases {
    my @rules = @_;
    my (@cases, %seen);

    foreach my $rule (@rules) {
        foreach my $op (@{$rule->{operations}}) {
            my @pads = @{$rule->{paddings}} ? @{$rule->{paddings}} : @{$paddings{$op}};
            foreach my $padding (@pads) {
                foreach my $probe (@{$rule->{probes}}) {
                    my %case = (op => $op, padding => $padding, %baseline);
                    $case{$rule->{Parameter}} = $probe;
                    my $id = join ' ', @case{qw(op padding modulus exponent)};
                    next if $seen{$id}++;
                    push @cases, judge(\%case, @rules);
                }
            }
        }
    }
    return @cases;
}

# Decide what every applicable rule says about a case.
sub judge {
    my ($case, @rules) = @_;

    $case->{refused_by} = [];
    foreach my $rule (@rules) {
        next unless rule_applies($rule, $case->{op}, $case->{padding});
        my $value = value($case->{$rule->{Parameter}}, $rule->{Rule});
        next if grep { $_->($value) } @{$rule->{approved}};
        push @{$case->{refused_by}}, $rule;
    }
    # The first refusal point reached is the one that fails.  With the
    # key check off, only the rules that refuse anyway still apply.
    $case->{refused_at} = first_stage(@{$case->{refused_by}});
    $case->{refused_at_check_off} =
        first_stage(grep { $_->{CheckOff} eq 'refused' } @{$case->{refused_by}});
    return $case;
}

sub first_stage {
    my @stages = sort { $stage_order{$a} <=> $stage_order{$b} }
                 map { $_->{RefusedAt} } @_;
    return $stages[0];
}

# The name of the key a case needs: rsa-2048-e65537, rsa-2048-e2pow256minus1
sub key_name {
    my ($case) = @_;
    my %words = ('^' => 'pow', '+' => 'plus', '-' => 'minus');
    (my $e = $case->{exponent}) =~ s/([\^+-])/$words{$1}/g;

    return "rsa-$case->{modulus}-e$e";
}

sub key_file {
    my ($keys, $case) = @_;

    return catfile($keys, key_name($case) . '.pem');
}

# Create, in the directory KEYS, every key the RULES file needs that is
# not there yet.  Returns the files it created.
sub make_keys {
    my %opts = @_;
    my (@made, %done);

    foreach my $case (make_cases(read_rules($opts{rules}))) {
        my $file = key_file($opts{keys}, $case);
        next if $done{$file}++ || -f $file;
        $opts{run_openssl}->(qw(genpkey -algorithm RSA -out), $file,
                             '-pkeyopt', "rsa_keygen_bits:$case->{modulus}",
                             '-pkeyopt', 'rsa_keygen_pubexp:'
                                 . value($case->{exponent})->bstr())
            or die "cannot create $file\n";
        push @made, $file;
    }
    return @made;
}

sub slurp {
    my ($file) = @_;

    open my $fh, '<:raw', $file or die "$file: $!\n";
    local $/;
    my $data = <$fh>;
    close $fh;
    return $data;
}

sub spew {
    my ($file, $data) = @_;

    open my $fh, '>:raw', $file or die "$file: $!\n";
    print $fh $data;
    close $fh;
}

sub controls {
    my ($case) = @_;

    return ('rsa_padding_mode:oaep', 'rsa_oaep_md:SHA256', 'rsa_mgf1_md:SHA256')
        if $case->{op} eq 'decrypt';
    my @ctrls = ("rsa_padding_mode:$case->{padding}");
    push @ctrls, 'rsa_pss_saltlen:32' if $case->{padding} eq 'pss';
    return @ctrls;
}

# The Input and Output of a case, made with the default provider.
sub vectors {
    my ($opts, $case, $keyfile) = @_;
    my $in = catfile($opts->{tmpdir}, 'fips-rules-in.bin');
    my $out = catfile($opts->{tmpdir}, 'fips-rules-out.bin');
    my @pkeyopts = map { ('-pkeyopt', $_) } controls($case);

    if ($case->{op} eq 'decrypt') {
        spew($in, $plaintext);
        $opts->{run_openssl}->(qw(pkeyutl -encrypt -inkey), $keyfile,
                               '-in', $in, '-out', $out, @pkeyopts)
            or die "cannot encrypt with $keyfile\n";
        return (slurp($out), $plaintext);
    }
    spew($in, sha256($message));
    $opts->{run_openssl}->(qw(pkeyutl -sign -inkey), $keyfile,
                           '-in', $in, '-out', $out,
                           '-pkeyopt', 'digest:SHA256', @pkeyopts)
        or die "cannot sign with $keyfile\n";
    return ($message, slurp($out));
}

sub case_text {
    my ($opts, $case, $keyname, $keyfile) = @_;
    my ($input, $output) = vectors($opts, $case, $keyfile);
    my @ctrls = map { "Ctrl = $_" } controls($case);
    my @data = ('Input = ' . unpack('H*', $input), 'Output = ' . unpack('H*', $output));
    my @test = $evp_test_lines{$case->{op}}->($keyname);
    my $what = "$case->{op}, $case->{padding}, modulus $case->{modulus}, exponent $case->{exponent}";

    return join("\n", "# $what: approved", 'Availablein = fips', @test,
                @ctrls, @data) . "\n"
        unless @{$case->{refused_by}};

    my $by = join ', ', map { $_->{Rule} } @{$case->{refused_by}};
    my $check_off = $case->{refused_at_check_off};
    return join("\n", "# $what: not approved ($by)",
                '# Security checks on: refused',
                'Availablein = fips', @test, 'Securitycheck = 1',
                @ctrls, @data,
                "Result = $refusal{$case->{refused_at}}->{$case->{op}}")
        . "\n\n"
        . join("\n", "# $what: not approved ($by)",
               $check_off ? ('# Key check off: still refused',
                             'Availablein = fips', @test, 'CtrlInit = key-check:0',
                             @ctrls, @data,
                             "Result = $refusal{$check_off}->{$case->{op}}")
                          : ('# Key check off: runs, reported as unapproved',
                             'Availablein = fips', @test, 'CtrlInit = key-check:0',
                             @ctrls, @data, 'Unapproved = 1'))
        . "\n";
}

# Write to the file handle OUT the evp_test cases for the RULES file, using
# the keys in the directory KEYS and TMPDIR for scratch files.
sub generate_tests {
    my %opts = @_;
    my $out = $opts{out};
    my %printed;

    print $out "# Generated from ", basename($opts{rules}),
        " by OpenSSL::FIPSRules.\n\n",
        "Title = FIPS approval rules from ", basename($opts{rules}), "\n";
    foreach my $case (make_cases(read_rules($opts{rules}))) {
        my $keyname = key_name($case);
        my $keyfile = key_file($opts{keys}, $case);

        die "$keyfile is missing: create it with util/mk-fips-rules-keys.pl and commit it\n"
            unless -f $keyfile;
        print $out "\nPrivateKey = $keyname\n", slurp($keyfile)
            unless $printed{$keyname}++;
        print $out "\n", case_text(\%opts, $case, $keyname, $keyfile);
    }
}

1;
