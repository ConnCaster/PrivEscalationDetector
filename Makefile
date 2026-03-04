BPF_CLANG ?= clang
CXX ?= g++

ARCH ?= x86
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH)
CXXFLAGS := -O2 -g -std=c++17 -Wall -Wextra -pedantic
LDLIBS := -lbpf -lelf -lz

all: privmon_v2

vmlinux.h:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

privmon_v2.bpf.o: privmon_v2.bpf.c privmon_v2.h vmlinux.h
	$(BPF_CLANG) $(BPF_CFLAGS) -x c -c $< -o $@

privmon_v2.skel.h: privmon_v2.bpf.o
	bpftool gen skeleton $< > $@

privmon_v2: privmon_v2.cpp privmon_v2.h privmon_v2.skel.h
	$(CXX) $(CXXFLAGS) privmon_v2.cpp -o $@ $(LDLIBS)

clean:
	rm -f privmon_v2 privmon_v2.bpf.o privmon_v2.skel.h vmlinux.h