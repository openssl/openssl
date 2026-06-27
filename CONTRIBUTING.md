HOW TO CONTRIBUTE TO OpenSSL
============================

Please visit our [Getting Started] page for other ideas about how to contribute.

  [Getting Started]: <https://openssl-library.org/community/getting-started>

Development is done on GitHub in the [openssl/openssl] repository.

  [openssl/openssl]: <https://github.com/openssl/openssl>

To request a new feature, ask a question, or report a bug,
please open an [issue on GitHub](https://github.com/openssl/openssl/issues).

Reporting security issues
-------------------------

If you believe you have found a security vulnerability, please do NOT
open a public GitHub issue or pull request; report it privately to
openssl-security@openssl.org.  See our [security policy] for details.

  [security policy]: <https://openssl-library.org/policies/general/security-policy/>

Submitting pull requests
------------------------

To submit a patch or implement a new feature, please open a
[pull request on GitHub](https://github.com/openssl/openssl/pulls).
Pull requests normally target the `master` branch; the committers
cherry-pick applicable changes to the release branches (`openssl-3.x`,
which take bug fixes and documentation only) at merge time.

If you are thinking of making a large contribution,
open an issue for it before starting work, to get comments from the community.
Someone may already be working on the same thing,
or there may be good reasons why a feature is not implemented.

### How many pull requests at a time

Have no more than three or four open pull requests at a time, and let
those be reviewed to completion before opening more.  Review, not
authorship, is the scarce resource in this project: every pull request
consumes the attention of at least two committers, and a batch submitted
together is reviewed no faster than the same batch spread over months;
it merely displaces everyone else's work, including security fixes.
This applies regardless of how good the changes are, and spacing
submissions over hours or days does not satisfy it.  Pull requests
opened well in excess of this may be closed without review, with a
request to resubmit at a sustainable rate.

When working through a list of candidate changes, choose those three or
four deliberately: send the ones you consider most important, not the
first on the list or the quickest to write, and explain in each why it
matters.  You know your list; we do not.  Without that ranking, the
judgement of what to look at first falls on the reviewers.

Nor is the answer to bundle them: a pull request carrying twenty
unrelated fixes is harder to review than any one alone, cannot be
merged piecemeal, and leaves every change blocked behind the one a
reviewer disagrees with.  Each pull request should address one logical
change (perhaps spread across multiple commits); what has to give is
how many you submit, not how much you put in each.

### You are the author of what you submit

You are the author of everything you submit, whatever produced the
first draft.  Before opening a pull request, you must have:

- read the change in full,
- understood why it is correct,
- built and tested it yourself, and
- satisfied yourself that the problem it fixes is real.

Be prepared to answer a reviewer's questions about any line of it.
The `Assisted-by:` trailer (see below) discloses that a tool was used;
it does not transfer responsibility for the result.

### Descriptions and commit messages

Provide a clear description of the issue or feature being addressed,
including any relevant implementation details and, for performance
improvements, benchmark results.

Pull requests and commits should be self-contained: a reader should
understand what changed and why without referencing related issues or
prior knowledge.  Commit messages should include all relevant details
for future contributors following the git history, with clear
explanations of what is changing and why.  Long descriptions are
encouraged if they aid understanding.  Keep commit message titles
(their first line) to 50-70 characters if possible.

### The review process

Pull requests (PRs) go through multiple phases before merging:

1. The label 'approval: review pending' is added.
2. Once you receive two or more approvals from [Committers], the label
   changes to 'approval: done'.
3. 24 hours later it changes to 'approval: ready to merge', provided
   the PR has not been updated in the meantime (any push, comment, or
   label change defers the transition, which is then done manually by
   a committer).
4. Some time after this, your PR is merged and closed.

Reviewers may ask for changes at any phase before merging, and any
changes (that change patch contents) require re-approval.

[Committers]: https://openssl-library.org/about/committers/index.html

Pull request guidelines
-----------------------

To make it easier to review and accept your pull request, please follow these
guidelines:

 1. Anything other than a trivial contribution requires a [Contributor
    License Agreement] (CLA), giving us permission to use your code.
    If your contribution is too small to require a CLA (e.g., fixing a
    spelling mistake), place the text "`CLA: trivial`" on a line by
    itself below the rest of your commit message, separated by an empty
    line, like this:

    ```
        One-line summary of trivial change

        Optional main body of commit message. It might contain a sentence
        or two explaining the trivial change.

        CLA: trivial
    ```

    Placing "`CLA: trivial`" only in the GitHub pull request
    description is not sufficient.

    [Contributor License Agreement]: <https://www.openssl.org/policies/cla.html>

    To amend a missing "`CLA: trivial`" line after submission, do the following:

    ```
        git commit --amend
        # add the line, save and quit the editor
        git push -f [<repository> [<branch>]]
    ```

 2. Similarly, if a non-trivial portion of a contribution was created
    using an AI tool, you must declare which agent and model were used,
    by adding `Assisted-by: {agent}:{model}` below the commit message:

    ```
        One-line summary of change with AI-generated portions

        Assisted-by: Claude:claude-sonnet-4-6
    ```

    Multiple Assisted-by trailers can be included if multiple tools were used:

    ```
        Assisted-by: Claude:claude-sonnet-4-6
        Assisted-by: ChatGPT:gpt-4o
        Assisted-by: GitHub Copilot:gpt-4.1
    ```

    Including AI-generated content in your contribution requires a
    signed CLA with the AI clauses (CLA v1.1 or later).

    If an AI model assisted with your contribution, consult the
    [OpenSSL AI Code and Documentation Contribution Policy].

    [OpenSSL AI Code and Documentation Contribution
    Policy]: <https://openssl-library.org/policies/general/ai-policy/>

 3. All source files should start with the following text (with
    appropriate comment characters at the start of each line and the
    year(s) updated):

    ```
        Copyright 20xx-20yy The OpenSSL Project Authors. All Rights Reserved.

        Licensed under the Apache License 2.0 (the "License").  You may not use
        this file except in compliance with the License.  You can obtain a copy
        in the file LICENSE in the source distribution or at
        https://www.openssl.org/source/license.html
    ```

 4. Patches should be as current as possible; expect to rebase often.
    We do not accept merge commits; remove them (usually by rebasing)
    before submission.

 5. Code provided should:

    - follow our [coding style](STYLE.md) and [documentation
      policy](DOCUMENTATION.md),
    - compile without warnings (where `gcc` or `clang` is available,
      verify this with the `--strict-warnings` `Configure` option),
    - use only portable features; OpenSSL compiles on many varied
      platforms.

    Consistent formatting is enforced with `clang-format`, configured
    in [.clang-format](.clang-format); OpenSSL uses `WebKit` style.
    You can configure git pre-commit to reformat your code automatically
    with the [.pre-commit-config.yaml](.pre-commit-config.yaml)
    configuration.  A [Perl tool](util/reformat-patches.sh) helps with
    reformatting existing patches.

    Clean builds via GitHub Actions are required.  They start
    automatically whenever a PR is created or updated (for first-time
    contributors, a maintainer may need to approve the workflow runs).

 6. When at all possible, code contributions should include tests,
    either added to an existing test or completely new.  See
    [test/README.md](test/README.md) for information on the test
    framework.

 7. New features or changed functionality must include documentation.
    See the `.pod` files in `doc/man[1357]` for examples of our style.
    Run `make doc-nits` to check that your documentation changes are
    clean.

 8. For user visible changes (API changes, behaviour changes, ...),
    consider adding a note in [CHANGES.md](CHANGES.md): a summarising
    description of the change, perhaps explaining the grander details.
    Look through existing entries for inspiration.  This is NOT simply
    a copy of git-log one-liners.  Security fixes also get an entry in
    CHANGES.md.  The file gives users in-depth information on what comes
    with a specific release, without sifting through the noisier
    git-log.

 9. Guidelines on integrating error output of new crypto library
    modules are in [crypto/err/README.md](crypto/err/README.md).

10. Once your pull request is being reviewed, use fixup commits where
    possible; they are squashed when the PR is merged.  Make them like
    this:

    ```
        # Add one or more updated files that needed changes
        git add <filename>

        # Do a fixup commit; <commit-id> is the id of a previous commit
        # that you want to fix up.
        git commit --fixup <commit-id>

        # Do a non-forced push
        git push
    ```

    To view commit-ids, use:

    ```
       git log
    ```

11. If a pull request addresses an [issue](https://github.com/openssl/openssl/issues/),
    the commit should include the line:

    ```
        Fixes: LINK
    ```

    where LINK is the HTTPS link to the issue on GitHub.

Repository Structure
--------------------

This section provides a guided tour of the OpenSSL source tree.  It is
aimed at newcomers who want to understand where things live and how the
major directories relate to each other.  Entries are listed breadth-first
so that the high-level layout is clear before drilling into details.

The authoritative build system description is in the `build.info` files
found throughout the tree; this page is a human-readable companion.

### Top-level Files

- **`Configure`** — Perl-based configuration script.  Running
  `perl Configure` is the first step when building from source.  It probes
  the platform, selects compilers and options, and writes the build files.
  Platform-specific templates live under `Configurations/`.

- **`config`** — A legacy wrapper that simply calls `Configure` with no
  additional logic.

- **`VERSION.dat`** — Defines the version number (major, minor, patch,
  pre-release tag) in a simple key=value format.  Build scripts read this
  file so that version information is managed in a single place.

- **`build.info` / `build.info.in`** — The top-level build description
  consumed by the build system.  Every directory that contributes source
  files has its own `build.info`.  Some subdirectories (e.g., `doc/`) have
  a `build.info.in` template from which `build.info` is generated by
  `make update`; the top-level `build.info` is maintained directly.

- **`INSTALL.md`** — Detailed build and installation instructions.
  Platform-specific notes are in the various `NOTES-*.md` files (e.g.,
  `NOTES-UNIX.md`, `NOTES-WINDOWS.md`).

- **`LICENSE.txt`** — The Apache License 2.0 under which OpenSSL 3.0 and
  later are distributed.

- **`CHANGES.md` / `NEWS.md`** — Release notes.  Significant user-visible
  changes go in `CHANGES.md`; summary highlights go in `NEWS.md`.

- **`README-PROVIDERS.md`**, **`README-FIPS.md`**, **`README-QUIC.md`** —
  Introductory documentation on the provider architecture, the FIPS module,
  and the QUIC implementation respectively.

### Major Directories

#### Library source

- **`crypto/`** — Source for **libcrypto**, the general-purpose cryptography
  library.  Organised into subdirectories by algorithm family or subsystem
  (e.g., `crypto/aes/`, `crypto/evp/`, `crypto/x509/`).  This is the
  largest part of the tree.

- **`ssl/`** — Source for **libssl**, implementing TLS, DTLS, and QUIC on
  top of libcrypto.  Key subdirectories include:
  - `ssl/statem/` — the TLS/DTLS handshake state machine
  - `ssl/record/` — the record layer
  - `ssl/quic/` — the QUIC protocol implementation

- **`include/`** — Public and internal header files, split into three
  subdirectories:
  - `include/openssl/` — public API headers installed for consumers
  - `include/internal/` — internal headers shared across libcrypto/libssl
  - `include/crypto/` — headers private to libcrypto

- **`providers/`** — Provider implementations.  OpenSSL 3.0 introduced a
  provider model that separates algorithm implementations from the core
  library.  This directory contains the default, legacy, fips, base, and
  null providers.  Algorithm-specific code lives under
  `providers/implementations/`, organised by operation type (ciphers,
  digests, kdfs, kem, keymgmt, signature, etc.).  See
  [provider-base(7)](doc/man7/provider-base.pod) and `README-PROVIDERS.md`.

#### Applications and demos

- **`apps/`** — Source for the **openssl** command-line tool.  Each
  subcommand (e.g., `openssl req`, `openssl x509`) is typically in its own
  C source file.

- **`demos/`** — Example programs showing how to use OpenSSL APIs for common
  tasks such as TLS clients/servers, certificate handling, encryption, and
  QUIC.

#### Testing

- **`test/`** — Test programs and supporting data.  Most tests use the
  OpenSSL test framework documented in `test/README.md`.

- **`test/recipes/`** — Test recipes: Perl scripts that drive the compiled
  test binaries.  Named by convention as `NN-test_name.t`, where NN
  determines execution order.

- **`fuzz/`** — Fuzzing harnesses for various parsers and protocol handlers.
  Seed corpora are stored in a separate submodule (`fuzz/corpora/`).

#### Documentation

- **`doc/`** — All documentation source.  See `doc/README.md` for a
  detailed description of this directory.  Key subdirectories:
  - `doc/man1/` — manual pages for the **openssl** command-line tools
  - `doc/man3/` — API reference for libcrypto and libssl functions
  - `doc/man5/` — configuration file formats
  - `doc/man7/` — overviews, guides and concept pages
  - `doc/internal/` — documentation for internal APIs (man3 and man7)
  - `doc/designs/` — design documents for some features
  - `doc/life-cycles/` — algorithm life-cycle diagrams
  - `doc/HOWTO/` — miscellaneous how-to notes
  - `doc/images/` — images used in documentation

#### Build system and configuration

- **`Configurations/`** — Platform-specific build configuration templates
  (e.g., `10-main.conf` for common platforms, `15-android.conf`,
  `50-win-onecore.conf`).  The `README.md` and `README-design.md` files
  here explain the system.

- **`util/`** — Build and maintenance utilities: scripts for reformatting
  patches (`util/reformat-patches.sh`), checking documentation
  (via `make doc-nits` which uses `util/find-doc-nits`), managing symbol
  numbering (`util/libcrypto.num`, `util/libssl.num`), and more.

- **`exporters/`** — CMake and pkg-config templates so that downstream
  projects can find the installed libraries.

- **`dev/`** — Developer tools and release engineering scripts
  (`dev/release.sh`).

#### Platform-specific

- **`VMS/`** — OpenVMS support files and install scripts.

- **`ms/`** — Windows-specific source, including the applink/uplink
  mechanism for resolving C runtime differences across DLL boundaries.

- **`os-dep/`** — OS-specific headers (e.g., Apple, Haiku).

#### External test suites (submodules)

Several third-party projects are linked as Git submodules for
interoperability and conformance testing:

- `pyca-cryptography/` — pyca/cryptography (Python)
- `krb5/` — MIT Kerberos 5
- `gost-engine/` — GOST engine
- `wycheproof/` — Google Wycheproof test vectors
- `tlsfuzzer/`, `tlslite-ng/`, `python-ecdsa/` — TLS fuzzer suite
- `oqs-provider/` — Open Quantum Safe provider
- `cloudflare-quiche/` — Cloudflare QUIC implementation (interop testing)
- `pkcs11-provider/` — PKCS#11 provider

These directories are normally empty in a fresh clone; populate them with
`git submodule update --init` when needed.

### Where to Put New Code

- Cryptographic algorithm implementations go under `crypto/` (for libcrypto)
  or under `providers/implementations/` if they are provider operations.
- TLS/DTLS/QUIC protocol code goes under `ssl/`.
- Public header files go in `include/openssl/`; internal headers in
  `include/internal/` or `include/crypto/`.
- New **openssl** subcommands go in `apps/`.
- Tests go in `test/` (see `test/README.md`); recipes in `test/recipes/`.
- API documentation goes in `doc/man3/`; overviews and guides in `doc/man7/`.

After adding new files, update the corresponding `build.info` and run
`make update` to regenerate bookkeeping files.  See
`doc/HOWTO/adding-functions.md` for details.
