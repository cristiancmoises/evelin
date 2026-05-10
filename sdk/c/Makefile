## evelin C SDK Makefile
##
## Builds the hello-evelin example against an installed libevelin.so.
##
## Override variables on the command line:
##   make EVELIN_PREFIX=/usr/local       # use /usr/local/lib/libevelin.so
##   make EVELIN_PREFIX=../../target/release  # in-tree build
##   make CC=clang
##
## Targets:
##   make            -> build hello-evelin
##   make test       -> compile-time + link-time + ABI sanity check
##   make clean      -> wipe binaries

# Default to the in-tree build artifact if run from a checked-out
# repository; otherwise fall back to system /usr/local.
EVELIN_PREFIX ?= /usr/local
LIBDIR        ?= $(EVELIN_PREFIX)/lib
INCDIR        ?= $(EVELIN_PREFIX)/include
ifeq ($(EVELIN_PREFIX),/usr/local)
  RPATH ?= $(LIBDIR)
else
  RPATH ?= $(abspath $(LIBDIR))
endif

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wpedantic -Wno-unused-parameter -std=c11
LDFLAGS  = -L$(LIBDIR) -Wl,-rpath,$(RPATH)
LDLIBS   = -levelin

all: examples/hello-evelin

examples/hello-evelin: examples/hello.c include/evelin.h
	$(CC) $(CFLAGS) -Iinclude $< $(LDFLAGS) $(LDLIBS) -o $@

test: examples/hello-evelin
	@echo "+++ ABI sanity"
	@./examples/hello-evelin /dev/null 2>&1 | grep -q 'libevelin' \
	  && echo "    libevelin loads from $(LIBDIR) — OK"
	@echo "+++ ldd"
	@ldd examples/hello-evelin | grep evelin

clean:
	rm -f examples/hello-evelin

.PHONY: all test clean
