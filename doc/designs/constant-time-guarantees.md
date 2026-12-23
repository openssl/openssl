Constant-time guarantees for private-key operations
===================================================

This document states what OpenSSL guarantees about the constant-time
behaviour of its private-key operations.  For each operation it gives what
the guarantee covers, what it requires of the caller, what it deliberately
leaves out, and how it is checked.  It currently covers DH, ECDH, ECDSA
and SM2; see [Known gaps][].

The guarantees apply to the implementations in libcrypto, as used by the
default provider.

What "constant time" means here
-------------------------------

An operation is constant time when its control flow, and the memory
addresses it accesses, do not depend on secret values.  Its running time, and
which cache lines it uses, then depend only on public values.

The guarantee addresses an attacker who measures timing or cache behaviour,
locally or remotely.  It does not address:

- power, electromagnetic or acoustic side channels
- fault injection
- speculative-execution attacks
- instructions whose latency depends on their operands, such as integer
  division or, on some processors, multiplication.  The validation described
  below cannot see these; the arithmetic is written to avoid division on
  secrets, but this is checked by review only.

Secret and public values
------------------------

Unless an operation's section says otherwise:

**Secret:**

- the private key value
- every value drawn from the private DRBG (`RAND_priv_bytes_ex()`)
- every intermediate value derived from these
- the shared secret produced by key agreement

**Public:**

- domain parameters: the group, the curve, the moduli and the group order
- all public keys, including the peer's
- the bit length of the private key, as stored.  This is a precondition, not
  something the implementation protects; see [Preconditions][].
- whether the operation succeeds
- how many times a rejection loop runs.  This depends only on values that
  were discarded, never on the value finally used.

### Declassification

Some values derived from secrets are public by construction, and the
implementation branches on them after marking them public
(`CONSTTIME_DECLASSIFY` or `constant_time_declassify_u32()`).  Each such
point is listed in the operation's section with the reason it is safe.
Declassification is checked by review, not by the tooling.

Preconditions
-------------

These apply to every operation below:

- **The key's length is public.**  Private keys are held as `BIGNUM`s, and a
  `BIGNUM`'s length (its `top`) is visible to code that reads it.  For a key
  drawn uniformly below the group order, a short key occurs with
  negligible probability.  Where a key is deliberately short (a DH private
  exponent sized from the security strength), its length is a public
  parameter.
- **Default provider only.**  The FIPS provider is built from the same
  sources but is not validated: it has its own DRBG and key objects, which
  the tests cannot mark secret, and a FIPS module in use may come from a
  different release than the rest of the library.
- **Default methods only.**  Custom methods such as a `DH_METHOD`, including
  a replacement `bn_mod_exp`, or an `EC_KEY_METHOD`, are outside the
  guarantee.
- **Validated configurations.**  The guarantee is checked for the compilers
  and targets listed in [Validation][].  Other compilers, flags and targets
  are expected to behave alike but are not checked; compilers can and do
  turn branch-free C into branches.

Validation
----------

A build with `enable-ct-validation` turns `CONSTTIME_SECRET` and
`CONSTTIME_DECLASSIFY` into Valgrind client requests that mark memory
undefined or defined.  Running a test under Valgrind's memcheck then reports
every conditional branch, memory index or system call argument that depends
on a secret.  `make test OSSL_VALGRIND_CT=yes` runs tests that way and fails
on any report.

The tests are:

- `test_pkey_ct`: the private-key operations end to end, through
  `EVP_PKEY_derive()`, `EVP_PKEY_sign()`, `EVP_PKEY_encrypt()` and
  `EVP_PKEY_decrypt()`, on provider keys.  The private key's limbs, all
  private DRBG output and the message SM2 encrypts are marked secret, so
  everything from the exponentiation or scalar multiplication to the
  output encoding is covered, including the random blinding.  Each EC
  case also runs with the private key set by `EC_KEY_set_private_key()`,
  as `EVP_PKEY_fromdata()` sets it, which allocates it wider than the group
  order.
- `test_ec_ct` and `test_fxn_ct`: individual EC and `OSSL_FXN` building
  blocks, with chosen inputs that the end-to-end test cannot force.

The daily `ct-validation` CI job runs these on x86-64 and AArch64, each with
and without assembly, and with `enable-ec_nistp_64_gcc_128`.

Limits of the method:

- Only executed paths are checked.  A path the tests do not reach is not
  validated, however similar it looks.
- memcheck follows data flow, not control flow.  A value computed by
  branching on a secret (for example `bn_correct_top()` on secret limbs)
  is reported once, at the branch, and then looks public.  Absence of later
  reports does not mean the value was not derived from a secret.
- Assembly is checked as executed, so a secret branch in assembly is
  reported like any other.  Reports accepted as safe are suppressed in
  `util/valgrind-ct.supp`, each with its reason, and listed in the
  operation's section.

DH
--

**In scope:** `ossl_dh_compute_key()` with the default method, for DH and
DHX keys, as reached by `DH_compute_key_padded()` and by `EVP_PKEY_derive()`
with `OSSL_EXCHANGE_PARAM_PAD` set or with the X9.42 KDF: the exponentiation
Z = y^x mod p, the SP 800-56A step 2 check on Z, and the output, either Z
padded to the length of p or the KDF applied to it.

**Postconditions:** the output buffer holds the padded shared secret, which
remains secret.  The return value (the length of p, or an error) is public.

**Declassified:**

- whether Z is 0, 1 or p - 1 (step 2).  Such a Z only arises from an invalid
  peer key or a broken group, and the operation fails.
- whether Z fits in the output length.  Z < p, so it always does.

**Out of scope:**

- **Unpadded output** (`DH_compute_key()`, and `EVP_PKEY_derive()` without
  the pad parameter) strips leading zero bytes, so its length reveals them.
  TLS 1.2 and earlier require this format; see CVE-2020-1968 (Raccoon).
- Key and parameter generation, key validation, and import and export.
- s390x, where the default method first tries the hardware
  exponentiation and Z returns as a `BIGNUM`.

ECDH
----

**In scope:** `ossl_ecdh_simple_compute_key()` for prime-field curves, as
reached by `EVP_PKEY_derive()`: the scalar multiplication of the peer's
point by the private key, including in cofactor mode, and the conversion of
the shared point to the bytes of its x-coordinate.

The scalar multiplication goes through `EC_POINT_mul_fxn()`, which uses the
curve's own implementation where there is one:

| Curve                      | Implementation                                      |
|----------------------------|-----------------------------------------------------|
| P-256                      | `ecp_nistz256` (assembly, on most 64-bit targets)   |
| P-224, P-256, P-384, P-521 | `ecp_nistp*`, with `enable-ec_nistp_64_gcc_128`     |
| SM2 (AArch64, RISC-V)      | `ecp_sm2p256` (assembly)                            |
| all other GF(p) curves     | generic Montgomery ladder, with coordinate blinding |

The generic ladder draws its blinding values from the private DRBG.  In
builds without assembly it uses plain coordinates for NIST primes with no
implementation of their own, such as P-192.

**Preconditions:** the private key is below the group order, as every key
OpenSSL generates is.  A larger key can be imported and still gives the
right result, but a scalar with more bits than the group's cardinality is
reduced by division, which is not constant time.

**Postconditions:** the output holds the shared secret, which remains
secret.

**Declassified:**

- whether the scalar has more bits than the group's cardinality, and with
  `ecp_nistz256` and `ecp_nistp*` whether it is wider than the field.  For
  a private key below the order, neither happens.
- which candidate blinding values are rejected, and how often the range is
  subtracted from a candidate.  Neither depends on the value kept.
- whether either of the ladder's points ends at infinity, which happens only
  for a scalar of 0 or n - 1
- whether the shared point is the point at infinity.  Only an invalid peer
  key gives that result, and the operation then fails.
- with `ecp_nistz256` and `ecp_nistp*`, whether the result's projective Z
  is one, which happens only by negligible chance
- with `ecp_nistp*`, whether `point_add` is given the same point twice, in
  which case it doubles instead.  In the fixed-window multiplication that
  happens only for a scalar within a few windows of the group order.
- whether the affine coordinates fit in the output length.  They are
  reduced, so they always do.

**Accepted reports in assembly:** `ecp_nistz256_point_add` branches to
point doubling when its two inputs are the same point.  In the fixed-window
multiplication that happens only for a scalar within a few dozen of the
group order.

**Out of scope:**

- binary-field (GF(2^m)) curves, which use the `BIGNUM` implementation
- s390x, whose P-256, P-384 and P-521 use the hardware implementation
- key generation, and validation of the peer's public key, which is public

ECDSA
-----

**In scope:** `ossl_ecdsa_simple_sign_sig()` for prime-field curves, as
reached by `EVP_PKEY_sign()`: generating the nonce k, either from the
private DRBG, the private key and the digest, or as in RFC 6979; the
multiplication of the generator by k; the inverse of k modulo the order;
and the computation of s.

The multiplication by k uses the implementations listed under [ECDH][], and
the inverse uses `ecp_nistz256`'s own where it applies, and
`OSSL_FXN_mod_inverse_prime()` otherwise.

**Postconditions:** the signature (r, s) is public.

**Declassified:**

- in the multiplication by k, everything declassified or accepted for the
  scalar multiplication in [ECDH][].  k is between 1 and n - 1, so the
  reasons given there hold for it as for a private key below the order.
- which candidate nonces are rejected, by either generator, and whether a
  candidate is zero.  None of these depends on the nonce kept.
- the x-coordinate of k * G, once converted at fixed width.  r is its
  reduction modulo the order.
- s

**Out of scope:**

- binary-field (GF(2^m)) curves, which use the `BIGNUM` implementation
- s390x, whose P-256, P-384 and P-521 sign with the hardware implementation
- the digest, which is public

SM2
---

**In scope:** with an SM2 key on the SM2 curve:

- signing, `sm2_sig_gen()`, as reached by `EVP_PKEY_sign()`: generating the
  nonce k from the private DRBG, the multiplication of the generator by k,
  and the computation of s
- encryption, `ossl_sm2_encrypt()`, as reached by `EVP_PKEY_encrypt()`:
  generating k, the multiplications of the generator and the public key by
  k, and the KDF and digest over the shared point and the message
- decryption, `ossl_sm2_decrypt()`, as reached by `EVP_PKEY_decrypt()`: the
  multiplication of C1 by the private key, and the KDF and digest over the
  shared point and the message

The multiplications use the implementations listed under [ECDH][].

**Preconditions:** in decryption, as for [ECDH][], the private key is
below the group order.  Signing reduces the key modulo the order without
division, so a larger key is handled in constant time.

**Postconditions:** the signature and the ciphertext are public.  The
plaintext that decryption returns remains secret.

**Declassified:**

- in the multiplications, everything declassified or accepted for the
  scalar multiplication in [ECDH][].  k is between 1 and n - 1, so the
  reasons given there hold for it as for a private key below the order.
- which candidate nonces are rejected, and in signing whether r + k is n.
  None of these depends on the nonce kept.
- the coordinates of k * G, once converted at fixed width: x1 in signing,
  from which r follows with the public digest, and C1 in encryption
- s
- whether the KDF output is all zero, which happens only by negligible
  chance.  Encryption then rejects the nonce, and decryption fails.
- whether decryption fails because the C3 digest does not match

**Out of scope:**

- SM2 keys on other curves.  Key generation accepts another group, though
  import does not.
- the digest that signing is given, which is public, and the lengths of
  the message and the ciphertext
- the parsing of the ciphertext in decryption, which is public

Known gaps
----------

- DSA and RSA
- key generation for every algorithm
- the FIPS provider
- a variant of `test_pkey_ct` that also marks the private key's length
  secret, to check [Preconditions][] mechanically
