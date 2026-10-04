# Kbuild out-of-tree module Makefile.
#
# Requires the matching kernel headers/build tree:
#   Debian/Ubuntu: sudo apt install linux-headers-$(uname -r)
#   Fedora/RHEL:   sudo dnf install kernel-devel-$(uname -r)
#
# Build:  make
# Load:   sudo insmod fw2go.ko                 (or: sudo insmod fw2go.ko block_port=2323)
# Check:  modinfo fw2go.ko ; lsmod | grep fw2go ; sudo dmesg | tail
# Unload: sudo rmmod fw2go

obj-m += fw2go.o
obj-m += fw2go_nat.o   # illustrative NAT example; see caveats in fw2go_nat.c

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
