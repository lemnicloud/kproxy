# make deploy and make deploy-prebuilt need HOST (the SSH destination) and APP
# (the service directory on the host). Pass them on the command line or keep
# them in an untracked local.mk.
-include local.mk

TARGET          ?= x86_64-unknown-freebsd
FREEBSD_RELEASE ?= 15.1-RELEASE
SYSROOT         ?=
CARGO_TARGET_DIR ?= target
BINARY          ?= $(CARGO_TARGET_DIR)/$(TARGET)/release/kproxy

ifneq ($(filter deploy deploy-prebuilt,$(MAKECMDGOALS)),)
ifeq ($(strip $(HOST)),)
$(error HOST is not set: run make deploy HOST=<ssh-destination> APP=<service-dir>, or set both in local.mk)
endif
ifeq ($(strip $(APP)),)
$(error APP is not set: run make deploy HOST=<ssh-destination> APP=<service-dir>, or set both in local.mk)
endif
endif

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
