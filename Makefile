# Build the XDP program, its libbpf skeleton, and the `fw` control tool.
CLANG   ?= clang
BPFTOOL ?= bpftool

# -mcpu=v3: BPF ISA v3 has atomic compare-and-exchange (kernel >= 5.12),
# used by the conntrack state machine.
BPF_CFLAGS := -O2 -g -target bpf -mcpu=v3 -I/usr/include/x86_64-linux-gnu -Wall
CFLAGS     := -O2 -g -Wall -Wextra
LDLIBS     := -lbpf -lelf -lz

all: fw

# 1. C -> BPF bytecode
# Makefile is a prerequisite so changing compiler flags forces a rebuild.
xdp_fw.o: xdp_fw.c fw_common.h Makefile
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

# 2. bytecode -> skeleton header (embeds xdp_fw.o, typed map/prog accessors)
xdp_fw.skel.h: xdp_fw.o
	$(BPFTOOL) gen skeleton $< > $@

# 3. user-space tool, with the BPF object compiled into it
fw: fw.c fw_common.h xdp_fw.skel.h Makefile
	$(CC) $(CFLAGS) $< -o $@ $(LDLIBS)

clean:
	rm -f fw xdp_fw.o xdp_fw.skel.h

.PHONY: all clean
