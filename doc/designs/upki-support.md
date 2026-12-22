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

To speed up distribution of certificate revocation information while preserving
user privacy Mozilla developed two mechanisms: OneCRL and CRLite. CRLite is a
method of distributing a list of all revoked end-entity certificates in a
relatively small binary file format. OneCRL is a way of distributing revocation
data about intermediate and root CA certificates. OpenSSL doesn't consume
either of those data sources now.

**UPKI** is the [rustls/upki](https://github.com/rustls/upki) tool suitable for
resolving this problem.  It's a Rust library having a C interface. It holds the
revocation data for the Web PKI in local files, and a tool keeps that data
up-to-date. The data format and the interface of the UPKI library are stable
enough for the needs of distributions. See Stability of the data format and
Version skew.

UPKI support for OneCRL data is tracked in
[rustls/upki#229](https://github.com/rustls/upki/issues/229), and is not
available yet.

For the purpose of this document we presume that the UPKI data consistency is
out of OpenSSL scope.

Why a separate library
----------------------

From the maintenance perspective it's beneficial to rely on a single API from
all the libraries that need revocation information. Also, when UPKI functionality
is extended, the new features become available for the consumers for free. By
contrast, a rebase of OpenSSL to a new version comes with a cost.

### Stability of the data format

The format has a specification,
[upki-revocation](https://c2sp.org/upki-revocation@v1.0.0) at C2SP, which
covers version 4 of the filter, the current one, and version `upkiidx1` of
the index. The project commits to semver, so no 1.x of the specification
will bring a breaking change.

### Complexity of the validation logic

A reader in OpenSSL would parse the index, parse each filter, calculate the key
to query the filter against (the specification gives the details).  A query is
much less complex than build a new filter, so the work is possible.  But it
adds a parser for a new binary format to libcrypto, that parser would read data
from an external feed, and OpenSSL would have to follow each change of the
specification.

Decisions from the design meeting
---------------------------------

The meeting agreed these points.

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
5. Platforms that consider the feature useful, can create alternative
   implementations of UPKI API that OpenSSL would consume.

The meeting did not settle the following:

- The runtime controls. These are the switch that turns the check on or
  off, and the path of the UPKI configuration file. This document
  proposes both. See Control.

Scope
-----

Current UPKI data covers only web PKI server certificates. It holds nothing
for client certificates, or for certificates for S/MIME or for code signing.
Private PKI and client certificates need a separate revocation policy and
data source.

By default OpenSSL makes the check when the purpose of the verification is
`X509_PURPOSE_SSL_SERVER`, which is what libssl asks for when a client
verifies the certificate of the server it connected to, and when it is
`X509_PURPOSE_ANY`, where the caller accepts any use and server
authentication is one of them.

A purpose the data holds nothing for, such as a client certificate or one
for S/MIME, is not asked about: that would cost a lookup for a question the
data cannot answer.

A verification that named no purpose at all, which is the state of a
freshly initialised `X509_STORE_CTX`, is not asked about either. It says
nothing about what the chain is for, and much of what reaches
`X509_verify_cert()` that way is not Web PKI. Such a caller asks for the
check with `X509_VERIFY_PARAM_set_upki_check()`.

If requested explicitly, any chain will be checked, but where the data was
never meant to cover it the expected result is `X509_UPKI_NOT_COVERED`
(see below).

How UPKI finds revocation data
------------------------------

OpenSSL gives UPKI the chain, with the end entity certificate first.
UPKI answers about the end entity certificate. It needs the issuer, so
the chain must hold a minimum of two certificates.

The UPKI procedure is described at
[revocation-check-procedure](https://c2sp.org/upki-revocation@v1.0.0#revocation-check-procedure).
UPKI reads the SCTs in the end entity certificate. Each SCT names a Certificate
Transparency log. UPKI uses the log identifier to select the filters that can
hold an answer and checks if the certificate is covered by any filter.

### Coverage

The method gives no answer in these conditions:

- The certificate holds no embedded SCT. A certificate that receives its
  SCTs in a TLS extension is an example.
- No Certificate Transparency log received the certificate. A
  certificate from a private certificate authority is an example.
- The revocation data does not cover the issuer.
- The issuer names are equal, but their DER bytes are different.

### A more general method

A question was asked in #34422: Can OpenSSL use a more general method, and
reject each certificate whose `SubjectPublicKeyInfo` matches a known bad
certificate?

The current data operated by UPKI does not permit that method. The hash of the
`SubjectPublicKeyInfo` selects the block of the *issuer*. The block then
holds the serial numbers of the revoked certificates. The data marks one
certificate. It does not mark one key.

This design does not prevent a general implementation later.

Where the check runs
--------------------

The position in the validation pipeline must satisfy two conditions.

**The chain must be authentic first.** `build_chain()` matches names and
key identifiers. It does not check signatures. UPKI states that the
caller verified the chain before the call.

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
2. It checks the validity dates, taking into account explicitly requested time
   (via `X509_V_FLAG_USE_CHECK_TIME`).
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

If a callback waives `X509_V_ERR_CERT_REVOKED`, the loop skips the depth 0
success call, the `X509_UPKI_REVOKED` status stays recorded.

If a required signature check fails and the callback waives it (like `s_client`
without `-verify_return_error`), we don't pass an unverified chain to the
UPKI library and leave the status at `X509_UPKI_NOT_CHECKED`.

The position also fixes which error an application sees first. OpenSSL
makes the CRL and the OCSP checks before `internal_verify()`. A
certificate that a CRL holds as revoked therefore fails before the UPKI
check.

### What this position does not cover

The UPKI check lives in the loop of `internal_verify()`. In each condition
below that loop does not run, or does not run for the end entity
certificate. OpenSSL then makes no check and the status stays
`X509_UPKI_NOT_CHECKED`.

`internal_verify()` has a separate path for a raw public key. That path has no
chain and no certificate, and UPKI doesn't have API for checking RPK, so
OpenSSL makes no UPKI check. A TLS connection that uses a raw public key (RFC
7250) gets no revocation check from this feature.

`X509_verify_cert()` gives the verification to `dane_verify()` when the
application enabled DANE. If the end entity certificate matches a
DANE-EE(3) TLSA record, that function authenticates the certificate from
the record alone: it builds no chain, it does not call
`internal_verify()`, and it issues the depth 0 success callback itself.
This agrees with RFC 7671, where a DANE-EE(3) match replaces the PKIX
rules for that certificate, and the domain that publishes the record
withdraws trust by removing it. For the usages DANE-TA(2), PKIX-TA(0) and
PKIX-EE(1), `dane_verify()` continues to the ordinary chain verification,
so the check runs as it does for any other verification.

An application can replace the function that verifies the chain via
`X509_STORE_set_verify()`. In that case `internal_verify()` does not run and
application must do UPKI checks itself if necessary.  This behavior should be
documented.

How OpenSSL reports the result
------------------------------

UPKI gives the following results. OpenSSL reports each one differently.

**Not revoked.** OpenSSL does nothing, and the verification continues.

**Revoked.** OpenSSL fails the verification at depth 0 with
`X509_V_ERR_CERT_REVOKED`. It uses the normal error path, and it adds no
new error code. An application that overrides errors can accept the
certificate, as it can for a CRL.

**Not covered.** OpenSSL does not call the callback, and the verification
continues. This is not the OCSP behaviour: a missing OCSP response fails the
verification through the callback. UPKI reports a certificate as not covered
in the normal conditions that Coverage lists, so OpenSSL treats it as an
absence of information and not as a failure.

**Data unavailable.** OpenSSL does not call the callback, and the verification
continues. Unlike the case above, this is not a normal condition: it means the
index is absent, unreadable or not parseable, or that the library returned a
code this OpenSSL does not know. A strict application distinguishes it from
**Not covered** through the status, and can reject it. See The status.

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
- `X509_UPKI_NOT_COVERED`. UPKI data does not cover this certificate.
- `X509_UPKI_UNAVAILABLE`. UPKI data is not available.

`X509_STORE_CTX_init()` sets the status to `X509_UPKI_NOT_CHECKED`. A
build without UPKI support always gives that value. These conditions also
give it:

- The chain holds fewer than two certificates.
- The connection uses a raw public key.
- The end entity certificate matched a DANE-EE(3) TLSA record. See
  Where the check runs.
- The configuration does not permit the check. See Control.
- The program is setuid or setgid and `config` is absent. See Control.
- The purpose is not `X509_PURPOSE_SSL_SERVER` and the application did not
  request the check explicitly. See Scope.
- The verification is a nested one, such as the verification of the
  issuer of a CRL. See Special cases.
- The application replaced the function that verifies the chain. See
  Where the check runs.

The first value is necessary. Without it, an application cannot separate
a check that ran from a verification that made no check. An application that
rejects each `X509_UPKI_NOT_COVERED` must not also reject each verification
that this feature does not cover.

If `upki_code` is not NULL, OpenSSL writes the numeric result from the UPKI
library, or 0 if it made no call, which includes every `X509_UPKI_NOT_CHECKED`
case and any error detected before the call. The value is the UPKI `enum
upki_result`, and it serves diagnostic purposes only. See Version skew for the
codes that a build of OpenSSL does not know.

### Reading the status in a TLS application

libssl creates the `X509_STORE_CTX` in `ssl_verify_cert_chain()` and frees
it before the handshake function returns. A TLS application therefore holds
no context after `SSL_connect()` or `SSL_do_handshake()`, and it cannot ask
the connection for the status. The function above serves a caller that owns
the context, which means a caller of `X509_verify_cert()`.

The hook for a TLS application is `SSL_CTX_set_cert_verify_callback()`.
libssl calls that callback in place of `X509_verify_cert()` and gives it the
context while the context is alive. A callback that delegates to
`X509_verify_cert()` reads the status there and applies the policy of the
application.

```c
static int cert_verify_cb(X509_STORE_CTX *ctx, void *arg)
{
    int status, code;

    if (X509_verify_cert(ctx) <= 0)
        return 0;                 /* the verification set the error */

    status = X509_STORE_CTX_get_upki_status(ctx, &code);
    if (status == X509_UPKI_UNAVAILABLE) {
        if (X509_STORE_CTX_get_error(ctx) == X509_V_OK)
            X509_STORE_CTX_set_error(ctx,
                                     X509_V_ERR_APPLICATION_VERIFICATION);
        return 0;
    }
    return 1;
}
```

The callback must set the error, and not only return 0. libssl reads
`X509_STORE_CTX_get_error()` after the callback returns, and reports that
value through `SSL_get_verify_result()`. A callback that returns 0 and
leaves the error at `X509_V_OK` gives a handshake that fails with a
verification result that holds success. The callback therefore keeps an
error that the verification set already, and sets
`X509_V_ERR_APPLICATION_VERIFICATION` when there is none.

A rejection ends the handshake only when the verification mode is not
`SSL_VERIFY_NONE`. This is the behaviour of each other verification error,
and this feature does not change it.

This route covers the strict policy without a new flag. OpenSSL therefore
adds no flag that promotes a status to an error.

A resumed handshake verifies no chain, so libssl calls no callback and the
application reads no status. See Future work.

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
retry = 300
```

`activate` turns the check on or off for the library context. `config` gives
the path of the UPKI configuration file. If `config` is absent, the UPKI
library selects the file. `retry` gives the interval of the probe that
Setuid programs and hosts that hold no data describes. Each load of the
configuration replaces the settings as a whole, and a key that a section
omits takes its default again.

A verification takes the settings one time and uses them to the end, so it
never mixes the `activate` of one load with the `config` of another.

The module fails only on a fault of the OpenSSL configuration itself, and
the UPKI settings of the library context then do not change. The
consequences belong to the configuration machinery, see
CONF_modules_load_file(3) and config(5). A fault of the UPKI data does not
fail the module. OpenSSL records it, and each verification that would
consult UPKI gives `X509_UPKI_UNAVAILABLE`.

**Verification.** An application sets the control for one verification with
`X509_VERIFY_PARAM_set_upki_check()`. The value is 1 to force the check despite
UPKI data may be not available for a particular purpose and 0 to prevent it,
and -1 means unset. The state can be found by
`X509_VERIFY_PARAM_get_upki_check()`.

The control must not be a verification flag. `X509_VERIFY_PARAM_inherit()`
merges flags with a bitwise OR, so a flag cannot carry the value "off"
from one parameter to another. A field with an "unset" value behaves
correctly, because `X509_VERIFY_PARAM` merges `purpose` and `auth_level`
in that way already.

### Setuid programs and hosts that hold no data

OpenSSL does not govern how the UPKI library finds its own configuration, and
the environment of a setuid or setgid program belongs to the user who starts
it and not to the administrator. OpenSSL therefore calls the UPKI library in
such a program only with the explicit `config` of the OpenSSL configuration
file, which the administrator controls. Without that setting OpenSSL makes no
check, and the status stays `X509_UPKI_NOT_CHECKED`. PR #34422 has this rule.

The UPKI library synthesizes its defaults when no file exists, so a host that
installed no revocation data is configured and not unconfigured. With
`activate = yes` each eligible verification would encode the chain and open an
index that is absent, which costs a system call for each handshake.

OpenSSL therefore limits the rate of that call instead of refusing it for
ever. A verification that finds no data records the moment of the next
attempt beside the settings of the library context, on the clock.
Until that moment the verifications that follow give `X509_UPKI_UNAVAILABLE`
and call nothing, and the first verification after it probes once more. A
probe that finds data clears the record, so the data that a distribution
installs after the start of a daemon reaches that daemon with no reload of
the configuration. `retry` holds the interval in seconds, 0 forbids the
retry, and the default is 300 seconds.

A rate does not remove the first probe. A daemon that runs under seccomp and
takes a signal for that call needs `activate = no`, or a rule that permits
the call. The rate bounds the cost of the probe; it does not avoid it.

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

OpenSSL makes one such verification that no caller can control.
`check_crl_path()` verifies the issuer of a CRL in a nested
`X509_STORE_CTX`. That context receives the parameters of the parent
through `X509_STORE_CTX_set0_param()`, so it holds the same purpose and
the same UPKI control, and its chain reaches `internal_verify()` like any
other. Without a rule OpenSSL would query UPKI for the certificate of the
CRL issuer, and could fail the nested verification with
`X509_V_ERR_CERT_REVOKED`. The purpose gives no protection here, because
the nested context inherits it.

OpenSSL therefore makes the check only when the context has no parent.
`check_crl_path()` sets the parent of the nested context, and it refuses
to recurse on a context that has one already, so the field states the
rule at no cost. A nested verification gives `X509_UPKI_NOT_CHECKED`, and
OpenSSL discards that context in any case.

This case differs from the four above. The caller cannot set the control,
because libcrypto creates the context. The rule belongs to the
implementation and not to the documentation of an API.

Build requirements
------------------

The library must reach `libcrypto` and the programs, and it must not reach
the FIPS provider: `providers/fips.so` must depend on the C library only.
The FIPS module contains no UPKI code, and an external library in its list
of dependencies moves an unverified component into the module that
`fipsinstall` signs.

The UPKI library must therefore have its own variable in the build
templates. The variable goes to the libraries and to the programs. A
loadable module receives it only if the module links `libcrypto` as an
archive, because a static `libcrypto` does not carry its own
dependencies. `providers/fips.so` links `libfips.a`, so this rule
excludes it.

Two build templates need the change: the Unix makefile template
and the Unix ninja template.

Version skew
------------

OpenSSL requires release 1.0 or later. The 1.0.0 pre-releases are not
suitable. The data format and the interface are stable from that release,
and there are no plans for a release series 2.0.

The UPKI library and OpenSSL release at different times. A distribution
can hold an older library than the one the developer used.

The numeric values of `enum upki_result` don't change between stable releases.
A new release can add a result code. The codes not known to a particular build
of OpenSSL are mapped to `X509_UPKI_UNAVAILABLE`.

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

- `providers/fips.so` has no dependency on the UPKI library.
- A revoked certificate fails the verification.
- A certificate that the data does not cover passes.
- The callback receives the same events as a build without UPKI, except that a
  revoked certificate replaces the success at depth 0 with
  `X509_V_ERR_CERT_REVOKED`. No case adds an event or changes their order.
- The four verifications above do not consult UPKI.
- Missing UPKI data gives `X509_UPKI_UNAVAILABLE`.
- With a short `retry`, data that appears between two verifications reaches
  the second one, and no reload of the configuration is needed.
- A chain that needs the verification of a CRL issuer makes no UPKI
  query for that issuer.
- A DANE-EE(3) connection gives `X509_UPKI_NOT_CHECKED`.

Canonical has a test suite, `test-upki`. The project can use it when the
contributor agreements permit.

Continuous integration needs two jobs. One job builds against a fixed
release of the library. The nightly job builds the library from its main
branch, to show a change in the interface early.

Future work
-----------

1. Enabling UPKI for Windows
2. Providing accessors for UPKI status in the case of session resumption.

Settled questions
-----------------

Two questions were left open when this document was first written. Both
are now decided, and the implementation follows the decisions.

1. **Does the check run by default?** Yes: `activate` defaults to on. A
   distribution wants the check on, because an application then gets the
   protection with no change of its own. A reviewer preferred
   `activate = no` for OpenSSL 4.2, because the feature is new; against
   that, a build has to be configured with `enable-upki` before any of
   this runs at all, which is already the switch that a party unsure of
   the feature can leave alone, and a library context that wants the
   check off has `activate = no` to say so.
2. **What default does `retry` take?** 300 seconds. A short interval
   picks the data up soon after a distribution installs it; a long one
   spares the hosts that hold none. Nothing waits on the interval except
   a host with no data, and a verification that reaches data at all
   clears the hold-off, so the cost of the choice falls only on how soon
   a host that gains data notices it.
