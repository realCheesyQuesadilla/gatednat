# Kbuild out-of-tree module Makefile.
#
# Requires the matching kernel headers/build tree:
#   Debian/Ubuntu: sudo apt install linux-headers-$(uname -r)
#   Fedora/RHEL:   sudo dnf install kernel-devel-$(uname -r)
#
# Build:        make
# Debug build:  make DEBUG=1        (adds FW2GO_DEBUG -> kernel log enabled)
# Load:         sudo insmod fw2go_nat.ko allow_ip=<src> [port=<N>] [target_port=<N>]
#               insmod does not pull dependencies -- ensure nf_nat + nf_conntrack
#               are loaded first (`sudo modprobe nf_nat nf_conntrack`), or load
#               with `sudo modprobe ./fw2go_nat.ko ...`.
# Check:        modinfo fw2go_nat.ko ; lsmod | grep fw2go_nat
# Unload:       sudo rmmod fw2go_nat
#
# If fw2go.c is present in this directory it is built too (it is a separate,
# independent module); if absent, only fw2go_nat is built. See below.

# Build only the modules whose .c is actually present. Kbuild otherwise aborts
# the whole build with "No rule to make target 'fw2go.o'" when a source file is
# missing (partial checkout, GitHub tarball, different tree layout) -- even if
# the module you actually want is sitting right there. If NO module matches,
# obj-m is empty and `make` succeeds having built nothing: there is no .ko and
# no error, so check obj-m first if that happens.
#
# $(src) is the directory Kbuild sets to this one; it may or may not carry a
# trailing slash depending on the kernel/M= form, so normalize it once here.
MODDIR := $(patsubst %/,%,$(or $(src),$(dir $(lastword $(MAKEFILE_LIST)))))
obj-m += $(foreach m,fw2go fw2go_nat,$(if $(wildcard $(MODDIR)/$(m).c),$(m).o))

# An empty obj-m makes Kbuild a no-op: it runs MODPOST, exits 0, and produces
# no .ko and no error -- indistinguishable from "I forgot to look". Fail loudly
# instead, so a wrong directory or a stripped tree is obvious.
ifeq ($(strip $(obj-m)),)
$(error no fw2go*.c found in $(MODDIR) -- wrong directory, or sources missing)
endif

# Logging is compile-time. `make DEBUG=1` defines FW2GO_DEBUG, which turns the
# FW2GO_LOG() calls in both modules into real pr_info() lines. The default
# build compiles them out entirely, including their format strings.
#
# Note: ccflags-$(DEBUG) would expand to ccflags-1, which Kbuild ignores -- only
# ccflags-y / ccflags-m are read. Use an explicit conditional; accept 1/y/yes.
DEBUG ?= 0
ifneq ($(filter 1 y Y yes,$(DEBUG)),)
ccflags-y += -DFW2GO_DEBUG
endif

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

# Kbuild tracks the full compile command in .*.o.cmd, so toggling DEBUG does
# trigger a rebuild on its own. `make debug` cleans first anyway so you never
# have to wonder which variant is sitting in the tree.
.PHONY: debug clean-debug
debug:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	$(MAKE) -C $(KDIR) M=$(PWD) DEBUG=1 modules
