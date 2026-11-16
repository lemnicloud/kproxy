HOST            ?= edge.lemniskett.moe
APP             ?= /data/srv/apps/kproxy.service
TARGET          ?= x86_64-unknown-freebsd
FREEBSD_RELEASE ?= 15.1-RELEASE
SYSROOT         ?=
CARGO_TARGET_DIR ?= target
BINARY          ?= $(CARGO_TARGET_DIR)/$(TARGET)/release/kproxy

.PHONY: build build-freebsd deploy deploy-prebuilt test test-deploy check proto-check
build:
	cargo build --locked --release

build-freebsd:
	TARGET="$(TARGET)" FREEBSD_RELEASE="$(FREEBSD_RELEASE)" SYSROOT="$(SYSROOT)" CARGO_TARGET_DIR="$(CARGO_TARGET_DIR)" sh scripts/build-freebsd.sh

deploy: build-freebsd
	$(MAKE) deploy-prebuilt

deploy-prebuilt:
	HOST="$(HOST)" APP="$(APP)" TARGET="$(TARGET)" BINARY="$(BINARY)" sh scripts/deploy.sh

test:
	cargo test --locked --all-targets
	$(MAKE) test-deploy

test-deploy:
	python3 -m unittest discover -s tests -p 'test_deploy.py' -v

check:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

proto-check:
	cmp proto/edge.proto ../backend/api/edge/v1/edge.proto
	cmp proto/storage.proto ../backend/api/storage/v1/storage.proto
