# socksgate - transparent SOCKS5 gateway with eBPF interception
#
# The eBPF object is compiled with clang when available, otherwise with
# `zig cc` (Zig ships clang/LLVM). The prebuilt object is checked in so that
# `go build` works without a BPF toolchain.

GO        ?= go
VERSION   ?=
CLANG     ?= clang
ZIG       ?= zig
MULTIARCH := $(shell gcc -print-multiarch 2>/dev/null || echo x86_64-linux-gnu)

BPF_SRC    := internal/redirect/bpf/tc_redirect.c
BPF_OBJ    := internal/redirect/bpf/tc_redirect.o
BPF_CFLAGS := -O2 -g -fdebug-prefix-map=$(CURDIR)=. -fdebug-compilation-dir=. -I/usr/include -I/usr/include/$(MULTIARCH)

ifeq ($(shell command -v $(CLANG) 2>/dev/null),)
BPF_CC := $(ZIG) cc -target bpfel-linux-gnu
else
BPF_CC := $(CLANG) -target bpf
endif

LDFLAGS :=
ifneq ($(VERSION),)
LDFLAGS := -ldflags "-X main.version=$(VERSION)"
endif

.PHONY: all bpf build test test-ebpf vet clean

all: build

bpf: $(BPF_OBJ)

$(BPF_OBJ): $(BPF_SRC)
	$(BPF_CC) $(BPF_CFLAGS) -c $< -o $@

build: bpf
	mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath $(LDFLAGS) -o bin/socksgate ./cmd/socksgate

test: bpf
	$(GO) test ./...

# Needs root (or CAP_BPF+CAP_NET_ADMIN); skips automatically otherwise.
test-ebpf: bpf
	$(GO) test ./internal/redirect -run TestTCDataPath -v

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
