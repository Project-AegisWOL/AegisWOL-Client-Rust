export PATH := $(HOME)/.cargo/bin:$(PATH)
CARGO ?= cargo

OS ?= all
ARCH ?= all
TLS ?= 1

BUILD_FLAGS :=
ifeq ($(TLS),0)
  BUILD_FLAGS += --no-tls
else ifeq ($(TLS),both)
  BUILD_FLAGS += --both-tls
endif

.PHONY: check fmt clippy test list-targets build build-all build-all-notls build-openwrt build-miwifi build-debian clean

check: fmt clippy test

fmt:
	$(CARGO) fmt --all -- --check

# --locked keeps CI (and local runs) honest: a stale Cargo.lock fails instead
# of being silently rewritten. scripts/build.sh already does the same.
clippy:
	$(CARGO) clippy --locked --all-targets -- -D warnings
	$(CARGO) clippy --locked --no-default-features --all-targets -- -D warnings

test:
	$(CARGO) test --locked --all-targets
	$(CARGO) test --locked --no-default-features --all-targets

list-targets:
	bash scripts/build.sh --list

# Flexible matrix build: e.g. `make build OS=miwifi ARCH=arm32` or `make build OS=debian ARCH=x64 TLS=0`
build:
	bash scripts/build.sh --os "$(OS)" --arch "$(ARCH)" $(BUILD_FLAGS)

build-all:
	bash scripts/build.sh

build-all-notls:
	bash scripts/build.sh --no-tls

build-openwrt:
	bash scripts/build.sh --os openwrt --arch "$(ARCH)" $(BUILD_FLAGS)

build-miwifi:
	bash scripts/build.sh --os miwifi --arch "$(ARCH)" $(BUILD_FLAGS)

build-debian:
	bash scripts/build.sh --os debian --arch "$(ARCH)" $(BUILD_FLAGS)

clean:
	$(CARGO) clean
	rm -rf dist
