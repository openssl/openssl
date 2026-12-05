#
# To run the demos when linked with a shared library (default) ensure
# that libcrypto is on the library path. For example:
#
#    LD_LIBRARY_PATH=../.. ./x509_sig_params cert.pem

TESTS = x509_sig_params

CFLAGS  = -I../../include -g -Wall
LDFLAGS = -L../..
LDLIBS  = -lcrypto

all: $(TESTS)

x509_sig_params: x509_sig_params.o

$(TESTS):
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	$(RM) *.o $(TESTS)

.PHONY: test
test: all
	@echo "\nX509 tests:"
	LD_LIBRARY_PATH=../.. ./x509_sig_params ../../test/certs/ee-cert.pem
	LD_LIBRARY_PATH=../.. ./x509_sig_params ../../test/certs/ee-cert.pem pad-mode
