Using OpenSSL Tests
===================

After a successful build, and before installing, the libraries should be tested.
Run:

    $ make test                                      # Unix
    $ mms test                                       ! OpenVMS
    $ nmake test                                     # Windows

**Warning:** you MUST run the tests from an unprivileged account
(or disable your privileges temporarily if your platform allows it).

If some tests fail, take a look at the section Test Failures below.

Test Failures
-------------

If some tests fail, look at the output.  There may be reasons for the failure
that isn't a problem in OpenSSL itself (like an OS malfunction or a Perl issue).
You may want increased verbosity, that can be accomplished like this:

Full verbosity, showing full output of all successful and failed test cases
(`make` macro `VERBOSE` or `V`):

    $ make V=1 test                                  # Unix
    $ mms /macro=(V=1) test                          ! OpenVMS
    $ nmake V=1 test                                 # Windows

Verbosity on failed (sub-)tests only
(`VERBOSE_FAILURE` or `VF` or `REPORT_FAILURES`):

    $ make test VF=1

Verbosity on failed (sub-)tests, in addition progress on succeeded (sub-)tests
(`VERBOSE_FAILURE_PROGRESS` or `VFP` or `REPORT_FAILURES_PROGRESS`):

    $ make test VFP=1

If you want to run just one or a few specific tests, you can use
the make variable TESTS to specify them, like this:

    $ make TESTS='test_rsa test_dsa' test            # Unix
    $ mms/macro="TESTS=test_rsa test_dsa" test       ! OpenVMS
    $ nmake TESTS="test_rsa test_dsa" test           # Windows

And of course, you can combine (Unix examples shown):

    $ make test TESTS='test_rsa test_dsa' VF=1
    $ make test TESTS="test_cmp_*" VFP=1

You can find the list of available tests like this:

    $ make list-tests                                # Unix
    $ mms list-tests                                 ! OpenVMS
    $ nmake list-tests                               # Windows

Have a look at the manual for the perl module Test::Harness to
see what other HARNESS_* variables there are.

To report a bug please open an issue on GitHub, at
<https://github.com/openssl/openssl/issues>.

For more details on how the `make` variables `TESTS` can be used,
see section Running Selected Tests below.

Running Selected Tests
----------------------

The `make` variable `TESTS` supports a versatile set of space separated tokens
with which you can specify a set of tests to be performed.  With a "current
set of tests" in mind, initially being empty, here are the possible tokens:

     alltests      The current set of tests becomes the whole set of available
                   tests (as listed when you do 'make list-tests' or similar).

     xxx           Adds the test 'xxx' to the current set of tests.

    -xxx           Removes 'xxx' from the current set of tests.  If this is the
                   first token in the list, the current set of tests is first
                   assigned the whole set of available tests, effectively making
                   this token equivalent to TESTS="alltests -xxx".

     nn            Adds the test group 'nn' (which is a number) to the current
                   set of tests.

    -nn            Removes the test group 'nn' from the current set of tests.
                   If this is the first token in the list, the current set of
                   tests is first assigned the whole set of available tests,
                   effectively making this token equivalent to
                   TESTS="alltests -xxx".

Also, all tokens except for "alltests" may have wildcards, such as *.
(on Unix and Windows, BSD style wildcards are supported, while on VMS,
it's VMS style wildcards)

### Examples

Run all tests except for the fuzz tests:

    $ make TESTS='-test_fuzz*' test

or, if you want to be explicit:

    $ make TESTS='alltests -test_fuzz*' test

Run all tests that have a name starting with "test_ssl" but not those
starting with "test_ssl_":

    $ make TESTS='test_ssl* -test_ssl_*' test

Run only test group 10:

    $ make TESTS='10' test

Run all tests except the slow group (group 99):

    $ make TESTS='-99' test

Run all tests in test groups 80 to 99 except for tests in group 90:

    $ make TESTS='[89]? -90' test

To run specific fuzz tests you can use for instance:

    $ make test TESTS='test_fuzz_cmp test_fuzz_cms'

To stochastically verify that the algorithm that produces uniformly distributed
random numbers is operating correctly (with a false positive rate of 0.01%):

    $ ./util/wrap.sh test/bntest -stochastic

Running Tests in Parallel
-------------------------

By default the test harness will execute the selected tests sequentially.
Depending on the platform characteristics, running more than one test job in
parallel may speed up test execution.
This can be requested by setting the `HARNESS_JOBS` environment variable to a
positive integer value. This specifies the maximum number of test jobs to run in
parallel.

Depending on the Perl version different strategies could be adopted to select
which test recipes can be run in parallel.  In recent versions of Perl, unless
specified otherwise, any task can be run in parallel. Consult the documentation
for `TAP::Harness` to know more.

To run up to four tests in parallel at any given time:

    $ make HARNESS_JOBS=4 test

Test time limit
---------------

Each test program is run under a watchdog so that a test which hangs is
identified rather than silently stalling the run. If a test program runs for
longer than a fixed time limit the watchdog assumes it has hung and aborts it
(via `abort()`). The abort marks that specific test as failed - so a hang is
attributed to the test responsible rather than appearing as an anonymous
stalled run - and, where the environment is configured to produce them, leaves
a core dump capturing every thread's stack, so it can be seen where the test
was wedged.

The limit defaults to 1800 seconds (30 minutes) per test program and can be
changed with the `OPENSSL_TEST_TIMEOUT` environment variable, which gives the
limit in seconds. Setting it to `0` (or a negative value) disables the
watchdog entirely.

    $ make OPENSSL_TEST_TIMEOUT=600 test

The limit applies to each individual test program, not to the test run as a
whole. It only covers test programs built on the test framework; helper
invocations of the `openssl` application are not affected.

Random numbers in tests
-----------------------

Some tests use random numbers as part of the test. In some cases a test failure
may occur for some random numbers, but not for others. The seed used for the
rand number generator can be set via the `OPENSSL_TEST_RAND_SEED` environment
variable. It can also be set via the `OPENSSL_TEST_RAND_ORDER` environment
variable which additionally randomises the order tests are run in (see below).

When a test fails the test harness will display the seed used during the test
(displaying either the `OPENSSL_TEST_RAND_SEED` or `OPENSSL_TEST_RAND_ORDER`
environment variable value that must be used to recreate the results), e.g.

    $ make OPENSSL_TEST_RAND_SEED=42 test

Randomisation of Test Ordering
------------------------------

By default, the test harness will execute tests in the order they were added.
By setting the `OPENSSL_TEST_RAND_ORDER` environment variable to zero, the
test ordering will be randomised. This additionally seeds the random number
generator used within the tests as described in the section above. If a randomly
ordered test fails, the seed value used will be reported.  Setting the
`OPENSSL_TEST_RAND_ORDER` environment variable to this value will rerun the
tests in the same order and will also seed the test random number generator.
This assures repeatability of randomly ordered test runs. This repeatability is
independent of the operating system, processor or platform used.

To randomise the test ordering:

    $ make OPENSSL_TEST_RAND_ORDER=0 test

To run the tests using the order defined by the random seed `42`:

    $ make OPENSSL_TEST_RAND_ORDER=42 test

Memory Allocation Failure Tests
-------------------------------

Some tests use the `ADD_MFAIL_TEST` framework to exhaustively verify that
functions handle every possible allocation failure gracefully. These tests
run repeatedly, failing one allocation later each iteration. The
`ADD_MFAIL_NO_CHECK_TEST` variant relaxes the requirement that the test
return 0 when a failure was triggered. The `ADD_MFAIL_ALL_TESTS` and
`ADD_MFAIL_ALL_NO_CHECK_TESTS` variants apply the same cycle to each index
of a parameterised test, the same way `ADD_ALL_TESTS` does.

The `ADD_MFAIL_SAMPLED_TEST(fn, cnt)` variant (and its `NO_CHECK` and `ALL`
forms) caps injection at `cnt` points: it injects at every allocation when
there are at most `cnt` of them, and otherwise samples `cnt` points spread
across the run. This keeps tests with very many allocations bounded. On
`no-cached-fetch` builds, where allocation counts explode, non-sampled tests
run the counting phase only and skip injection; sampled tests still run.

An mfail test returns 1 on success or 0 on failure; under `NO_CHECK` a 0 is
tolerated since a function may legitimately fail when an allocation fails.
Returning -1 forces a failure that is reported even under `NO_CHECK`, for
assertions that must hold regardless of which allocation was made to fail.

Testutil installs the mfail hooks at the start of `main()`. If a constructor
in the test or a linked library uses libcrypto's default allocator before
then, for example to initialize a C++ global object, hook installation fails.
The test program reports the failure on stderr and exits with `EXIT_FAILURE`.
A test that needs a pre-main allocation can use a dedicated executable and set
`OPENSSL_TEST_MFAIL_DISABLE=1` for that invocation. This preserves allocation
failure injection for the other tests.

Behavior is controlled with the following environment variables:

    OPENSSL_TEST_MFAIL_DISABLE=1    Disable mfail custom allocator installation.

    OPENSSL_TEST_MFAIL_SKIP_ALL=1   Skip all mfail tests.

    OPENSSL_TEST_MFAIL_SKIP_SLOW=1  Skip mfail tests whose allocation count
                                    exceeds the slow threshold.

    OPENSSL_TEST_MFAIL_SLOW=N       Slow threshold (default 1000).

    OPENSSL_TEST_MFAIL_COUNT=N      Override the sampled point count, taking
                                    precedence over the per-test value.

    OPENSSL_TEST_MFAIL_COUNT_ONLY=1 Run the counting phase only, never inject.

    OPENSSL_TEST_MFAIL_POINT=N      Run only failure point N (0-indexed),
                                    useful for debugging a specific failure.

    OPENSSL_TEST_MFAIL_START=N      Start iteration from point N, skipping
                                    earlier points that are already fixed.

    OPENSSL_TEST_MFAIL_BACKTRACE=1  Print a backtrace at each injection point
                                    and at each free of a watched secret.

    OPENSSL_TEST_MFAIL_WATCH_ALLOC=N
                                    Print a backtrace at allocation N of
                                    a secret watch, as numbered in its report.

For example, to debug a failure at allocation point 42:

    $ OPENSSL_TEST_MFAIL_POINT=42 ./test/crltest -test test_crl_diff_mfail

Or to skip already-fixed points and collect remaining failures:

    $ OPENSSL_TEST_MFAIL_START=13 make TESTS=test_crl test

The mfail allocator can also check that a secret is cleared before its memory
is freed. After `MFAIL_watch_secret(secret, len)`, every block allocated from
then on is searched for an exact copy of the secret when it is freed. The
watch ends with `MFAIL_watch_end()`, or when the test function returns, and
the test fails if the secret was found. It can be called repeatedly to watch
for more secrets and in an mfail test it is checked after each iteration. The
watch is not thread safe and does nothing if mfail is not installed or under
valgrind.

Running Tests under Valgrind
----------------------------

Normally, testing for memory leaks is accomplished by building Openssl with the
enable-asan option, which links the library with the compiler asan library.  However
some people prefer to use valgrind to do dynamic instrumentation for memory leak checking.
OpenSSL also offers a suppression file to suppress reachable memory leaks, that are often
inappropriately considered to be true leaks.  In order to maintain and test this
suppression file, OpenSSL tests can be run under valgrind automatically.

To run the test suite under valgrind:

    $ make OSSL_USE_VALGRIND=yes test

Doing so will create valgrind.log file for each test under the test-runs subdirectory.
