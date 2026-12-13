# socksgate - transparent SOCKS5 gateway with eBPF interception
#
# The eBPF object is compiled with clang when available, otherwise with
# `zig cc` (Zig ships clang/LLVM). The prebuilt object is checked in so that
# `go build` works without a BPF toolchain.

GO        ?= go
VERSION   ?= $(shell sed -n 's/.*var version = "\(.*\)"/\1/p' cmd/socksgate/main.go)
ARCH      ?= $(shell dpkg --print-architecture 2>/dev/null || echo amd64)
PREFIX    ?= /usr/local
BINDIR    ?= $(PREFIX)/bin
SYSCONFDIR ?= /etc/socksgate
SYSTEMD_UNIT_DIR ?= /usr/lib/systemd/system
DESTDIR   ?=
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

.PHONY: all bpf build test test-ebpf vet clean install install-system uninstall deb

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

install: build
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(SYSCONFDIR) $(DESTDIR)$(SYSTEMD_UNIT_DIR)
	install -m 0755 bin/socksgate $(DESTDIR)$(BINDIR)/socksgate
	test -e $(DESTDIR)$(SYSCONFDIR)/config.yaml || install -m 0600 config.example.yaml $(DESTDIR)$(SYSCONFDIR)/config.yaml
	sed 's|/usr/local/bin/socksgate|$(BINDIR)/socksgate|' deploy/socksgate.service > $(DESTDIR)$(SYSTEMD_UNIT_DIR)/socksgate.service
	chmod 0644 $(DESTDIR)$(SYSTEMD_UNIT_DIR)/socksgate.service
	@echo "Installed. Create the service user and enable the unit:"
	@echo "  useradd --system --no-create-home --shell /usr/sbin/nologin socksgate"
	@echo "  chown -R socksgate:socksgate $(SYSCONFDIR)"
	@echo "  systemctl daemon-reload && systemctl enable --now socksgate"

# install-system also creates the service user and enables the unit. It is
# deliberately separate from `install`, which must stay DESTDIR-safe for
# packaging.
install-system: install
ifneq ($(DESTDIR),)
	@echo "install-system cannot be used with DESTDIR; use 'make install'" >&2
	@exit 1
else
	@test "$$(id -u)" -eq 0 || { echo "install-system must run as root" >&2; exit 1; }
	id -u socksgate >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin socksgate
	chown -R socksgate:socksgate $(SYSCONFDIR)
	systemctl daemon-reload
	systemctl enable socksgate
	systemctl restart socksgate
	@echo "socksgate installed and running."
endif

# deb builds a Debian package with dpkg-deb (no extra tooling).
DEB_VERSION := $(subst -,,$(VERSION))
DEB_ROOT    := debian/socksgate

deb: build
	rm -rf $(DEB_ROOT)
	mkdir -p dist
	$(MAKE) install DESTDIR=$(CURDIR)/$(DEB_ROOT) PREFIX=/usr SYSTEMD_UNIT_DIR=/usr/lib/systemd/system
	mkdir -p $(DEB_ROOT)/DEBIAN
	printf '%s\n' \
	  'Package: socksgate' \
	  'Version: $(DEB_VERSION)' \
	  'Architecture: $(ARCH)' \
	  'Maintainer: socksgate contributors <noreply@example.com>' \
	  'Section: net' \
	  'Priority: optional' \
	  'Description: transparent SOCKS5 gateway with eBPF interception' \
	  ' Intercepts forwarded IPv4/TCP traffic with eBPF and relays it through' \
	  ' SOCKS5 providers and WireGuard tunnels.' \
	  > $(DEB_ROOT)/DEBIAN/control
	printf '/etc/socksgate/config.yaml\n' > $(DEB_ROOT)/DEBIAN/conffiles
	install -m 0755 deploy/deb/postinst $(DEB_ROOT)/DEBIAN/postinst
	install -m 0755 deploy/deb/prerm $(DEB_ROOT)/DEBIAN/prerm
	install -m 0755 deploy/deb/postrm $(DEB_ROOT)/DEBIAN/postrm
	dpkg-deb --root-owner-group --build $(DEB_ROOT) dist/socksgate_$(DEB_VERSION)_$(ARCH).deb
	@echo "Built dist/socksgate_$(DEB_VERSION)_$(ARCH).deb"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/socksgate
	rm -f $(DESTDIR)$(SYSTEMD_UNIT_DIR)/socksgate.service
	@echo "Kept $(SYSCONFDIR) (configuration and secrets)."

clean:
	rm -rf bin
