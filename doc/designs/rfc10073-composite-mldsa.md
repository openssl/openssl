RFC 10073 composite ML-DSA internal API
========================================

[`prov/rfc10073_sig.h`](../../providers/common/include/prov/rfc10073_sig.h)
declares the shared provider interface for composite signatures. The core
will be compiled into both `libdefault.a` and `libfips.a`, like
`$FIPSCOMMON` in `providers/common/build.info`. This design covers the six
ML-DSA profiles in [RFC 10073 Section 10.4][profiles].

Provider and core responsibilities
----------------------------------

- Provider setup selects a profile by NID and fetches its components with the
  caller's library context and property query. Operations reuse those fetches.
- Profile getters expose the pre-hash digest and buffer sizes. The caller
  pre-hashes the message. The core builds M' and signs it with both
  components, using the profile label as the ML-DSA context. Verification
  requires both signatures to pass. Both operations reject a key whose
  profile differs from the prepared algorithms.
  [RFC 10073 Sections 2 and 3][operations]
- The core handles raw keys and signatures, including the 32-byte ML-DSA
  seed in private keys. Provider adapters handle algorithm identifiers,
  ASN.1 and PEM. [RFC 10073 Section 4][formats]

FIPS fetch routing and approved-service indicators will be addressed with
the implementation.

[operations]: https://datatracker.ietf.org/doc/html/rfc10073#section-2
[formats]: https://datatracker.ietf.org/doc/html/rfc10073#section-4
[profiles]: https://datatracker.ietf.org/doc/html/rfc10073#section-10.4
