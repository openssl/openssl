UPKI support in certificate validation
======================================

Status
------

This document is based on the outcome of a design meeting and on an attempt at
an implementation.

The OpenSSL committers and members of the community had a design meeting
on 11 December 2026. The
[outcome of that meeting](https://openssl-communities.org/d/ErURI8i1/outcome-upki-design-meeting-11-dec-2026)
gives the decisions that this document starts from.

[PR #34422](https://github.com/openssl/openssl/pull/34422) was the
attempt at an implementation. This attempt demonstrated that the
design was not complete. This document fills the gaps and sharpens the requirements.

Revocation processing from the distribution perspective
-------------------------------------------------------

A distribution supplies a package that holds the trusted CAs and the revocation
data. In case of compromise of a trusted certificate, the distribution must
respin that package and release it. This work takes time, and it has a
cost.

Mozilla developed this method as CRLite covering the leaf certificates, and
Firefox uses it. OneCRL covers the intermediate certificates (eMudhra incident).
OpenSSL doesn't consume such data now.

**UPKI** is the [rustls/upki](https://github.com/rustls/upki) tool suitable for
resolving this problem.  It's a Rust library having a C interface. It holds the
revocation data for the Web PKI in one local file, and a tool keeps that file
current. The data format and the interface of the UPKI library are stable
enough for the needs of distributions. This is true for release 1.0 and later,
and on the condition that OpenSSL does not depend on the numeric values in the
interface. See Version skew.

UPKI support for OneCRL data is tracked in
[rustls/upki#229](https://github.com/rustls/upki/issues/229), and is not
available yet.

For the purpose of this document we presume that the UPKI data consistency is
out of OpenSSL scope.

Benefits of having UPKI as a separate library
---------------------------------------------

From the maintenance perspective it's beneficial to rely on a single API from
all the libraries that need revocation information. Also, on extending the UPKI
functionality, the new features become available for the consumers for free. By
contrast, a rebase of OpenSSL to a new version comes with a cost.

### Stability of the data format

The format has a specification:
[upki-revocation](https://c2sp.org/upki-revocation@main) at C2SP. It
covers version 4 of the filter and version `upkiidx1` of the index.
Filter versions 0 to 3 and index version `upkiidx0` come before the
specification, and it does not cover them.

The reference points to `@main`. The specification therefore tracks the
main branch of its repository, and it has no frozen version. It gives no
commitment of compatibility. A reader in OpenSSL must follow a document
that can change at any time, and support on these terms looks risky.

The files hold a format version. A reader can therefore refuse a version
that it does not know. A refusal gives no answer, and the verification
continues, so a change of the format does not break a release.

But a reader that refuses the data also stops to give answers. Only a
new release of the reader corrects this. If OpenSSL holds the reader,
that correction waits for an OpenSSL release. If the UPKI library holds
the reader, the distribution updates one package, and OpenSSL does not
change.

### Complexity of the validation logic

The specification gives the operations that a reader in OpenSSL must do:

- Parse the index file. The index maps a Certificate Transparency log
  identifier to a filter file, and it holds a timestamp range for each
  log.
- Parse the filter. Each filter holds coverage data, an index for each
  issuer, an approximate filter and an exact filter.
- Calculate the key of the certificate. The key is
  `SHA-256(issuer_spki_hash || serial)`.
- Query each filter that covers a `(LogID, timestamp)` pair of the
  certificate, and aggregate the results of the queries.

A query is much less complex than a build, and OpenSSL never builds a
filter. The work is therefore possible. But it adds a parser for a
binary format to libcrypto, that parser reads data from an external
feed, and OpenSSL must follow each change of the specification.

Decisions from the design meeting
---------------------------------

The meeting agreed these points. This document keeps them.

1. The current scope is TLS only. An extension to all X.509 verification is of
   interest later.
2. The new build option `enable-upki` is defined, off by default. When on,
   OpenSSL links the UPKI library dynamically. OpenSSL does not use
   `dlopen()`. OpenSSL does not link the library statically. OpenSSL does
   not include a copy of the code.
3. OpenSSL uses the native interface in `upki.h`. OpenSSL does not use
   the verification callback in `upki-openssl.h`.
4. The proposed integration point is `X509_verify_cert()` in `x509_vfy.c`. A
   caller that does not use libssl can ask for the check through
   `X509_VERIFY_PARAM`.
5. Platforms that have no Rust compiler are deliberately out of scope.

The meeting did not settle the following:

- The runtime controls. These are the switch that turns the check on or
  off, and the path of the UPKI configuration file. This document
  proposes both. See Control.

Scope
-----

Current UPKI data covers only web PKI server certificates. Private
PKI and client certificates need a separate revocation policy and data source.
There is interest in an extension to all X.509 verification later.

OpenSSL therefore makes the check only when the purpose of the verification is
`X509_PURPOSE_SSL_SERVER`. A client certificate uses
`X509_PURPOSE_SSL_CLIENT`, and the data holds no answer for it.

A check of a certificate for S/MIME or for code signing gives no answer,
because the revocation data covers the Web PKI. OpenSSL does not make a
check that cannot give an answer.

How UPKI finds revocation data
------------------------------

OpenSSL gives UPKI the chain, with the end entity certificate first.
UPKI answers about the end entity certificate. It needs the issuer, so
the chain must hold a minimum of two certificates.

UPKI reads the SCTs in the end entity certificate. Each SCT names a
Certificate Transparency log. UPKI uses the log identifier to select the
filter that can hold an answer.

UPKI then identifies the certificate. It uses the SHA-256 hash of the
`SubjectPublicKeyInfo` of the issuer to select a block of the filter.
The block holds serial numbers. UPKI compares the issuer name as raw DER
bytes.

### Coverage

The method gives no answer in these conditions:

- The certificate holds no embedded SCT. A certificate that receives its
  SCTs in a TLS extension is an example.
- No Certificate Transparency log received the certificate. A
  certificate from a private certificate authority is an example.
- The revocation data does not cover the issuer.
- The issuer names are equal, but their DER bytes are different.

The feature therefore protects a part of the chains that an application
verifies.

### A more general method

A reviewer asked a question. Can OpenSSL use a more general method, and
reject each certificate whose `SubjectPublicKeyInfo` matches a known bad
certificate?

This data does not permit that method. The hash of the
`SubjectPublicKeyInfo` selects the block of the *issuer*. The block then
holds the serial numbers of the revoked certificates. The data marks one
certificate. It does not mark one key.

A list of keys to reject is a different set of data, and this feed does
not supply one. OpenSSL also has a method for such a list already. An
administrator removes the certificate authority from the trust store, or
marks the certificate authority as not trusted. A key to reject is a
trust problem, not a revocation problem.

This design does not prevent a general interface later.

Where the check runs
--------------------

The position in the validation pipeline must satisfy two conditions.

**The chain must be authentic first.** `build_chain()` matches names and
key identifiers. It does not check signatures. UPKI states that the
caller verified the chain before the call. If OpenSSL calls UPKI
earlier, an attacker sends an unsigned certificate that holds false
SCTs, and OpenSSL then reads files from the disk.

**The callback must not receive a new event.** An application gives
OpenSSL a verification callback. The callback receives one event for
each certificate, and the event for depth 0 is the last one. A
reviewer showed that an error after the final success at depth 0
confuses some callbacks.

The two conditions exclude a separate step before `internal_verify()`.
They also exclude a separate step after it.

### The proposal

`internal_verify()` examines the chain from the trust anchor to the end
entity certificate. For each certificate it does these operations in
this sequence:

1. It verifies the signature.
2. It checks the validity dates.
3. It sets the current certificate, the current issuer and the depth.
4. It calls the verification callback to signal success at that depth.

OpenSSL makes the UPKI check in the last iteration of this loop. The
check comes after operation 3 and before operation 4. OpenSSL makes the
check one time for each verification, and only for the end entity
certificate.

At that point these conditions are true:

- OpenSSL verified the signature of each certificate in the chain. The
  end entity certificate is the last of them.
- The current certificate is the end entity certificate, and the current
  issuer is its issuer. The callback therefore receives the correct
  context, and the check adds no code for this.
- The callback received no event for depth 0 yet. The result of the
  check can therefore change that event. A revoked certificate replaces
  the success at depth 0. It does not add an event after it.

The callback receives the same quantity of events as before, and it
receives them in the same sequence.

### What this position does not cover

`internal_verify()` has a separate path for a raw public key. That path
has no chain and no certificate, so OpenSSL makes no UPKI check. A TLS
connection that uses a raw public key (RFC 7250) gets no revocation
check from this feature.

An application can replace the function that verifies the chain. It uses
`X509_STORE_set_verify()` for this. Such an application does not get the
UPKI check, because `internal_verify()` does not run.

The behaviour is correct, because an application that verifies the
chain itself also selects the checks. The documentation must give this
rule.

OpenSSL makes the CRL and the OCSP checks before `internal_verify()`. A
certificate that a CRL holds as revoked therefore fails before the UPKI
check.

How OpenSSL reports the result
------------------------------

UPKI gives three results. OpenSSL reports each one differently.

**Not revoked.** OpenSSL does nothing, and the verification continues.

**Revoked.** OpenSSL fails the verification at depth 0 with
`X509_V_ERR_CERT_REVOKED`. It uses the normal error path, and it adds no
new error code. An application that overrides errors can accept the
certificate, as it can for a CRL.

**No answer.** OpenSSL does not call the callback, and the verification
continues. This is not the OCSP behaviour: a missing OCSP response fails
the verification through the callback. UPKI gives no answer in normal
conditions, so OpenSSL treats it as an absence of information and not as
a failure.

The third rule needs a reason. A certificate that gets no answer is not
a bad certificate. A new installation holds no revocation data. A
private certificate authority is not in the data. UPKI also refuses to
parse some certificates that OpenSSL accepts. None of these conditions
is a fault in the certificate, so none of them changes the result of the
verification.

This rule keeps the public behaviour stable. A build with `enable-upki`
gives the same callback events as a build without it.

### The status

An application that wants a stricter policy reads the status after the
verification. The proposed function is:

```c
int X509_STORE_CTX_get_upki_status(const X509_STORE_CTX *ctx,
                                   int *upki_code);
```

It gives one of these values:

- `X509_UPKI_NOT_CHECKED`. OpenSSL made no check.
- `X509_UPKI_NOT_REVOKED`. UPKI holds the certificate as not revoked.
- `X509_UPKI_REVOKED`. UPKI holds the certificate as revoked.
- `X509_UPKI_NO_ANSWER`. UPKI gave no answer.

`X509_STORE_CTX_init()` sets the status to `X509_UPKI_NOT_CHECKED`. A
build without UPKI support always gives that value. These conditions also
give it:

- The configuration does not permit the check. See Control.
- The purpose is not `X509_PURPOSE_SSL_SERVER`. See Scope.
- The chain holds fewer than two certificates.
- The connection uses a raw public key.
- The application replaced the function that verifies the chain. See
  Where the check runs.

The first value is necessary. Without it, an application cannot separate
a check that gave no answer from a verification that made no check. An
application that rejects each `X509_UPKI_NO_ANSWER` must not also reject
each verification that this feature does not cover.

If `upki_code` is not NULL, and the status is not
`X509_UPKI_NOT_CHECKED`, OpenSSL writes the numeric code from the UPKI
library. This value is for diagnostic messages only. Its meaning depends
on the version of the library, so an application must not compare it.
See Version skew.

Control
-------

Three levels of control are needed.

**Build.** The option `enable-upki` adds the support. It is off by
default. A build without the option does not link the library, and the
new functions report that the check is not available.

**Library context.** A section of the OpenSSL configuration file holds
the settings. The name in the initialization section is `upki_section`.

```text
[openssl_init]
upki_section = upki_sect

[upki_sect]
activate = yes
config = /etc/upki/config.toml
```

`activate` turns the check on or off for the library context. `config`
gives the path of the UPKI configuration file. If `config` is absent, the
UPKI library selects the file. A section that OpenSSL cannot read fails
the load of the configuration file, and the library context does not
change.

**Verification.** An application sets the control for one verification
with `X509_VERIFY_PARAM_set_upki_check()`. The value is 1 to make the
check, 0 to prevent it, and -1 to use the setting of the library context.

The control must not be a verification flag. `X509_VERIFY_PARAM_inherit()`
merges flags with a bitwise OR, so a flag cannot carry the value "off"
from one parameter to another. Applications and OpenSSL also save the
flags, clear them and restore them, and that sequence loses any state
that the flags word does not hold. A field with an "unset" value behaves
correctly, because `X509_VERIFY_PARAM` merges `purpose` and `auth_level`
in that way already.

Special cases
-------------

`SSL_dup()` must keep the value of the connection. It merges the
parameters with `X509_VERIFY_PARAM_inherit()`, which fills only the
fields that the copy does not set. `SSL_new()` sets those fields from the
`SSL_CTX` first, so the value of the connection is lost. This fault
exists today for `purpose`, `trust` and `auth_level`. A separate change
must correct it.

Some code calls `X509_verify_cert()` to build a chain, or to examine a
certificate that it trusts already. These verifications must not consult
revocation data.

OpenSSL has four of them today:

- `ssl_add_cert_chain()` builds the chain of the local endpoint.
- `SSL_CTX_build_cert_chain()` does the same for an application.
- `OSSL_CMP_certConf_cb()` examines a new certificate from a CMP server.
- `ocsp_verify_signer()` examines an OCSP responder certificate that
  carries `id-pkix-ocsp-nocheck`.

Each of these must set the UPKI verification control to 0. The documentation
must state the rule, because such callers can appear later.

Build requirements
------------------

The library must reach `libcrypto` and the programs. It must not reach
the FIPS provider.

`providers/fips.so` must depend on the C library only. The FIPS module
contains no UPKI code. An external library in its list of dependencies
moves an unverified component into the module that `fipsinstall` signs.

The UPKI library must therefore have its own variable in the build
templates. The variable goes to the libraries and to the programs. A
loadable module receives it only if the module links `libcrypto` as an
archive, because a static `libcrypto` does not carry its own
dependencies. `providers/fips.so` links `libfips.a`, so this rule
excludes it.

Four build templates need the change: the Unix and Windows makefile
templates, and the Unix and Windows ninja templates. The Windows build
needs a test, because nobody has built this configuration.

Version skew
------------

The UPKI library and OpenSSL release at different times. A distribution
can hold an older library than the one the developer used.

The numeric values of `enum upki_result` changed between releases. A new
release can add a result. OpenSSL must therefore name only the results
that every supported release holds, and it must treat every other value
as "no answer". OpenSSL must never compare the numbers.

The UPKI configuration file also rejects a setting that the library does
not know. A file that one release accepts can fail with another.

OpenSSL requires release 1.0 or later. The 1.0.0 pre-releases are not
suitable.

Tests
-----

The tests must not need the network, and they must not need revocation
data from a server.

A test can build a cache that marks a certificate as revoked. The
certificate must carry an SCT. `test/certs/embeddedSCTs1.pem` is
suitable. The test writes the index file and one filter, and it points
the UPKI configuration at that directory. PR #34422 showed that a script
can do this.

The tests must cover these cases:

- A revoked certificate fails the verification.
- A certificate that the data does not cover passes.
- The callback receives the same events as a build without UPKI.
- The four verifications above do not consult UPKI.
- `providers/fips.so` has no dependency on the UPKI library.

Canonical has a test suite, `test-upki`. The project can use it when the
contributor agreements permit.

Continuous integration needs two jobs. One job builds against a fixed
release of the library. The nightly job builds the library from its main
branch, to show a change in the interface early.

Open questions
--------------

1. **Does the check run by default?** A distribution wants the check on,
   because an application then gets the protection with no change. A
   reviewer prefers `activate = no` for OpenSSL 4.2, because the feature
   is new. The proposal in this document works with either value.
2. **Must `X509_STORE_CTX_get_upki_status()` have a flag that promotes
   "no answer" to an error?** Such a flag gives a strict application one
   call instead of two. It also adds a public flag that only this feature
   uses.
