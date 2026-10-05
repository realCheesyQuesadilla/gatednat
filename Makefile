# Kbuild out-of-tree module Makefile.
#
# Requires the matching kernel headers/build tree:
#   Debian/Ubuntu: sudo apt install linux-headers-$(uname -r)
#   Fedora/RHEL:   sudo dnf install kernel-devel-$(uname -r)
#
# Build:        make
# Debug build:  make DEBUG=1        (adds FW2GO_DEBUG -> kernel log enabled)
# Load:    sudo insmod fw2go.ko                 (or: sudo insmod fw2go.ko block_port=2323)
# Check:   modinfo fw2go.ko ; lsmod | grep fw2go ; sudo dmesg | tail
# Unload:  sudo rmmod fw2go

obj-m += fw2go.o
obj-m += fw2go_nat.o   # illustrative NAT example; see caveats in fw2go_nat.c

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
