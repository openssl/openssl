# Opt-in verification for prehashed ECDSA signing

## Requirements and assumptions

An application that explicitly selects this mode needs each returned
signature to pass verification against the input digest and the signing key's
public component. The initial scope is the raw `EVP_PKEY_sign()` operation
with a native EC key pair from the built-in default provider. Existing
initializers retain their signing semantics. The proposal addresses the
prehashed ECDSA scope of [OpenSSL #19055](https://github.com/openssl/openssl/issues/19055).

The guarantee assumes an intact caller, key, digest, verifier and runtime.
The same software verifier can reject an invalid result prior to its release.
The mode adds one ECDSA verification and a temporary DER buffer for each
successful materializing call.

## API and entry-point checks

`EVP_PKEY_sign_init_verified_ex(ctx, params)` configures the checked
operation with ordinary ECDSA parameters. EVP confirms the original
key-management object and the concrete identity of the built-in provider.
The signature fetch respects the library context and property query and
must select that same provider. EVP supplies the original native key
directly to the provider. Both key components are required.

The provider acknowledges the private capability using a parameter identified
by its address. EVP requires a marked capability response and a marked
active response. The setter enables a one-way latch. An ordinary caller
using the same parameter spelling gets the established unknown-parameter
behavior. The latch persists through successful duplication and ends on
reinitialization. Failed initialization clears the previous operation and
its partial replacement. Initialization returns 1 when armed, -2 when
the key or selected method cannot supply the capability, and 0 for other
initialization errors.

## Signature release

A null output pointer keeps the existing upper-bound query. The checked
provider checks input length and capacity, then signs into a buffer bounded
by `ECDSA_size()`. It verifies the staged DER signature over the original
digest with the same key's public component. Exactly one from the verifier
permits a copy into the destination. An output-producing failure returns
zero length and preserves the caller's destination bytes. The provider clears
and frees any allocated staging buffer on the common cleanup path.

The FIPS build excludes the checking code. Custom providers, message signing,
DigestSign and other algorithm families are outside the initial scope.
Neither the provider dispatch table contract nor an existing public symbol
has to change.

## Alternatives and extension

A generic Boolean parameter preserves the existing API entry points, but
many setters acknowledge unknown parameters. A universal parameter would
need an explicit capability contract to protect applications from silent
fallback. Signing and verifying in application code can enforce the same
release condition when implemented correctly. A strict initializer makes
that condition part of the existing EVP sign operation for this scope.

Future providers or signature modes would need explicit contracts for
support, key ownership and verification before inclusion. The private
parameter leaves that extension open without creating a public parameter
contract in this proposal.

## Example and verification

Create an `EVP_PKEY_CTX` for a native key and check every return value.
After verified initialization, call the existing size-query and sign
operations with the precomputed digest.

```c
if (EVP_PKEY_sign_init_verified_ex(ctx, params) != 1)
    goto err;
if (EVP_PKEY_sign(ctx, NULL, &siglen, NULL, 0) != 1)
    goto err;
sig = OPENSSL_malloc(siglen);
if (sig == NULL || EVP_PKEY_sign(ctx, sig, &siglen, digest, digestlen) != 1)
    goto err;
```

The in-tree tests cover three curves, supported nonce modes, size checks,
digest-length errors, context duplication, reinitialization and ordinary
public verification. Local fixtures independently exercise the API
observable outcomes of allocation, initialization and verifier failure.
Provider, ABI and timing checks use matched pristine and candidate builds.
