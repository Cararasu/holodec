# Builds the simavr single-step harness into build/oracle/avr_oracle (relative to
# the repository root). Needs gcc, libsimavr-dev and libelf-dev (Linux/WSL).
#   make -C tools/oracle          build
#   make -C tools/oracle test     build and run selftest.sh
#   make -C tools/oracle clean

HERE := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
ROOT := $(abspath $(HERE)/../..)
OUT  := $(ROOT)/build/oracle
BIN  := $(OUT)/avr_oracle

# GNU make predefines CC, so ?= would never apply; the command line still wins
# (make CC=clang).
CC       = cc
CFLAGS   ?= -O2 -g
WARN     := -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2
CPPFLAGS += -I/usr/include/simavr
LDLIBS   += -lsimavr -lelf

all: $(BIN)

$(BIN): $(HERE)/avr_oracle.c $(HERE)/Makefile | $(OUT)
	$(CC) $(WARN) $(CFLAGS) $(CPPFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)

$(OUT):
	mkdir -p $@

test: $(BIN)
	$(HERE)/selftest.sh

clean:
	rm -f $(BIN)

.PHONY: all test clean
