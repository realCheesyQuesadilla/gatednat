# SPDX-License-Identifier: MIT OR GPL-2.0
obj-m += fw2go.o

KDIR ?= /lib/modules/$(shell uname -r)/build

# make DEBUG=1 for the verbose FW2GO_LOG() build.
ifeq ($(DEBUG),1)
ccflags-y += -DFW2GO_DEBUG
endif

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
