.PHONY: build test check proto-check
build:
	cargo build --locked --release

test:
	cargo test --locked --all-targets

check:
	cargo fmt --check
	cargo clippy --locked --all-targets -- -D warnings

proto-check:
	cmp proto/edge.proto ../backend/api/edge/v1/edge.proto
	cmp proto/storage.proto ../backend/api/storage/v1/storage.proto
