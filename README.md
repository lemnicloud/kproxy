# kproxy

[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

The stateless HTTP and QUIC edge proxy of [angelbase](https://angelbase.ai.id). The backend owns routing and encrypted certificates; kproxy keeps them only in memory.

kproxy terminates HTTP/1.1, HTTP/2 and HTTP/3 on ports 80 and 443, routes requests to service cells, and serves TLS with certificates supplied by the backend. It keeps **no configuration, certificates or routes on disk**. The backend owns desired state, ACME issuance and renewal, and encrypted certificate storage; kproxy receives complete snapshots over authenticated gRPC.

> **Naming.** angelbase is the product. `angelcloud` is its internal code name and still appears in some paths, such as `/data/log/angelcloud` and the build cache directory. These names are operational and are not going to change.

## Contents

- [How it fits into angelbase](#how-it-fits-into-angelbase)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Building](#building)
- [Configuration](#configuration)
- [Testing](#testing)
- [Deployment](#deployment)
- [Limits](#limits)
- [Project layout](#project-layout)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## How it fits into angelbase

angelbase is a Heroku- and Fly.io-style platform as a service built on FreeBSD jails. Its components live in separate repositories in the [lemnicloud](https://github.com/lemnicloud) organization:

| Repository | Role |
|---|---|
| [backend](https://github.com/lemnicloud/backend) | Control plane: desired state, certificates, ACME, edge records |
| [runner](https://github.com/lemnicloud/runner) | Per-host agent that runs service cells in jails and serves direct S3 streams |
| **kproxy** (this repository) | Public edge proxy |
| [kproxy-logs-ingest](https://github.com/lemnicloud/kproxy-logs-ingest) | Ships kproxy access logs to VictoriaLogs and admits direct S3 activity |
| [frontend](https://github.com/lemnicloud/frontend) | Web console, including public traffic profile selection |
| [user-docs](https://github.com/lemnicloud/user-docs) | Source of the [user documentation](https://angelbase.ai.id/docs/) |

## Features

- **HTTP/1.1, HTTP/2 and HTTP/3.** Pingora handles HTTP/1.1 and HTTP/2. Quinn and `h3` handle HTTP/3 over QUIC through a loopback-only bridge into the same Pingora request pipeline. `Alt-Svc` advertises the QUIC port once the UDP listener is up.
- **Post-quantum TLS.** kproxy configures `X25519MLKEM768` with classical fallbacks and refuses to start without them. HTTP/3 and outbound TLS use statically linked AWS-LC; TCP TLS uses the platform OpenSSL.
- **Routing.** Only public `web` services get hosts. Hosts match exactly or by a one-label wildcard, case-insensitively. Requests balance across ready cells by active requests, with bounded connection failover. Worker and private services get no public route.
- **Path routes.** Service routes (for example `/api` to another web service) are resolved at the edge, with optional prefix stripping, exact matches and longest-prefix ordering.
- **On-demand services.** For routes the backend marks as wakeable, kproxy reports services that have been idle for the snapshot's idle timeout and, when a request arrives with no ready cell, asks the backend to wake the service and waits up to the wake timeout.
- **Custom domains and ACME.** HTTP-01 challenge lookups go to the backend over authenticated gRPC; the backend decides which domains are eligible.
- **Direct S3.** For opted-in namespaces, S3 requests stream directly to the runner that holds the volume; ListBuckets is a backend metadata call.
- **Static sites.** Page hosts serve a public S3 volume as a website: `index.html`, clean URLs, an optional SPA fallback and a `404.html`, with real content types, caching and compression.
- **Public traffic profiles.** Operator-defined profiles provide CrowdSec IP bans, CrowdSec AppSec inspection, and Anubis forward authentication. Profiles apply to a service's hostname, custom domains and routes.
- **Headers.** Forwarding, identity and security headers, response compression, and built-in error pages. Split `Cookie` fields are joined with `; ` for HTTP/1.1 upstreams and across the HTTP/3 bridge; `Set-Cookie` fields stay separate. Cookie values are never parsed or logged.
- **Access logs.** JSON lines on stdout in the Caddy access-log shape, with trusted tenant and service fields. Cookies and credentials are redacted. Process messages go to stderr.
- **Health.** `/healthz`, `/readyz` and `/metrics` on a loopback admin listener.

## How it works

```text
Internet ──HTTP/1.1, HTTP/2, HTTP/3──► kproxy ──► service cells
                                          ▲
                                          │ gRPC Watch: routes, TLS, trust policy
                                          │ gRPC Report: applied revision, errors
                                       backend
```

- **Snapshots.** `Watch` sends a complete, content-hashed snapshot: routes, custom domains, S3 routes, trust policy and certificate references. kproxy validates the whole snapshot and swaps it in atomically. In-flight requests keep the snapshot they started with.
- **Certificates.** The snapshot carries certificate hashes; kproxy fetches only the pairs it does not hold and never writes keys to disk. A bad certificate is reported and isolated; it does not reject the snapshot.
- **Outages.** A running proxy keeps serving its last valid snapshot during a backend outage. A restarted proxy stays unready until the backend supplies a snapshot, because it has no local cache.
- **Credentials.** The edge credential is a shared secret in the proxy's protected environment; the backend stores only its SHA-256 hash. Rotate it by replacing the backend hash and restarting the proxy.

## Requirements

To build:

- A current stable Rust toolchain (edition 2024).
- A C compiler, CMake, `pkgconf`, `protoc`, and OpenSSL development files.
- **OpenSSL 3.5 or newer** at runtime and build time, for the post-quantum key exchange groups. FreeBSD 15.1 base OpenSSL qualifies.

To run: FreeBSD 15 (the supported target) or another Unix-like system with OpenSSL 3.5, plus a reachable backend edge gRPC service. Production hosts need only the binary and the base OpenSSL libraries.

## Building

```sh
make build          # native release binary: target/release/kproxy
make check          # cargo fmt --check and clippy with warnings denied
make proto-check    # compare proto/ with the backend's copies in ../backend
```

On FreeBSD, build against the base OpenSSL:

```sh
OPENSSL_NO_VENDOR=1 OPENSSL_LIB_DIR=/usr/lib OPENSSL_INCLUDE_DIR=/usr/include make build
```

`Cargo.lock` pins dependencies, and builds use `--locked`. `proto/edge.proto` and `proto/storage.proto` are copies of the backend's protocol files and are compiled by `build.rs`; keep them in sync with the [backend](https://github.com/lemnicloud/backend) (`make proto-check` expects it checked out at `../backend`).

### Cross-compiling for FreeBSD

```sh
make build-freebsd
```

[`scripts/build-freebsd.sh`](scripts/build-freebsd.sh) builds `target/x86_64-unknown-freebsd/release/kproxy` for FreeBSD 15.1 from macOS or Linux. On the first run it downloads the matching FreeBSD `base.txz`, verifies it against the release `MANIFEST`, and caches the headers and libraries under `${XDG_CACHE_HOME:-$HOME/.cache}/angelcloud/kproxy/`. On a FreeBSD host of the target architecture it builds natively.

On macOS, prepare the tools once:

```sh
brew install llvm lld cmake protobuf
rustup target add x86_64-unknown-freebsd
```

| Variable | Default | Meaning |
|---|---|---|
| `TARGET` | `x86_64-unknown-freebsd` | Rust target; `aarch64-unknown-freebsd` is also supported |
| `FREEBSD_RELEASE` | `15.1-RELEASE` | Release whose sysroot is downloaded |
| `SYSROOT` | downloaded | Use an existing FreeBSD sysroot instead |
| `CARGO_TARGET_DIR` | `target` | Cargo output directory |
| `CLANG`, `LLD`, `LLVM_AR` | detected | Cross toolchain overrides |

## Configuration

kproxy is configured by flags or environment variables:

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--backend` | `KPROXY_BACKEND` | `http://127.0.0.1:7443` | Backend edge gRPC URL; `https://` selects verified TLS |
| `--edge-id` | `KPROXY_EDGE_ID` | required | Edge record ID in the backend |
| `--token` | `KPROXY_TOKEN` | required | Edge credential, at least 32 characters |
| `--ca-file` | `KPROXY_CA_FILE` | system pool | CA bundle for a private backend CA |
| `--http` | `KPROXY_HTTP` | `[::]:80` | HTTP listener |
| `--https` | `KPROXY_HTTPS` | `[::]:443` | HTTPS listener |
| `--quic` | `KPROXY_QUIC` | `[::]:443` | HTTP/3 UDP listener |
| `--bridge` | none | `127.0.0.1:9088` | QUIC-to-Pingora bridge; must be loopback |
| `--admin` | none | `127.0.0.1:9090` | Health and metrics listener; must be loopback |
| `--anubis-address` | `KPROXY_ANUBIS_ADDRESS` | `127.0.0.1:8923` | Shared Anubis instance for forward authentication |
| `--lapi` | `KPROXY_CROWDSEC_LAPI` | off | CrowdSec Local API URL |
| `--appsec` | `KPROXY_CROWDSEC_APPSEC` | off | CrowdSec AppSec URL |
| `--key` | `KPROXY_CROWDSEC_KEY` | none | CrowdSec bouncer key |
| `--poll-seconds` | `KPROXY_CROWDSEC_POLL_SECONDS` | `10` | CrowdSec decision poll interval |
| `--concurrency` | `KPROXY_APPSEC_CONCURRENCY` | `64` | Concurrent AppSec checks |
| none | `KPROXY_ACTIVITY_SOCKET` | `/var/run/kproxy-activity.sock` | kproxy-logs-ingest socket that admits direct S3 mutations |

A minimal run:

```sh
export KPROXY_EDGE_ID="<edge record id>"
export KPROXY_TOKEN="<at least 32 random bytes>"
export KPROXY_BACKEND="http://127.0.0.1:7443"
kproxy
```

A bare address or `http://` backend uses plaintext gRPC, which is the default on private networks and WireGuard. `https://` requires a verified certificate; kproxy never falls back to plaintext.

In the backend, the edge record must have `driver=kproxy`, a `region`, and `token_hash` set to the lowercase SHA-256 hex digest of the token. An edge without a region receives no snapshot. Keep the token in a root-owned file with mode `0600`.

### Built-in pages

These files are compiled in with `include_str!`; rebuild after editing them. Application error responses pass through unchanged.

| File | Used for |
|---|---|
| [`html/4xx.html`](html/4xx.html) | Unknown host |
| [`html/403.html`](html/403.html) | Security policy denial (CrowdSec, AppSec) |
| [`html/5xx.html`](html/5xx.html) | No upstream or upstream failure |
| [`html/secret.txt`](html/secret.txt) | Response for `/.well-known/secret.txt` |

### Anubis forward authentication

Anubis is enabled per service through an `edge_configs` profile with `kind: "anubis"` and `config: {"mode":"forward_auth"}`. kproxy talks to a shared Anubis instance over HTTP at `KPROXY_ANUBIS_ADDRESS`; it does not embed Anubis.

Platform domain verification and ACME run first. For protected routes, `/.within.website/` and below stream to Anubis with the customer host, trusted client IP and original URI. Other requests use a bodyless check request that copies only `Cookie` and `User-Agent`. A 2xx admits the request, a 401 redirects to the challenge, and a 403 returns the forbidden page. Timeouts and unexpected statuses fail closed. A challenged first POST becomes a GET, and the visitor must submit it again, because the edge never replays mutations.

## Testing

```sh
cargo fmt --check
cargo test --locked --all-targets
make test-deploy    # deployment script tests with mock ssh and scp
make test           # cargo test plus test-deploy
```

The Rust suite covers protocol negotiation, route boundaries, snapshot rejection, client-IP trust, cookie handling, log redaction and embedded pages. `make test-deploy` needs Python 3.

The backend repository has end-to-end tests that run a real kproxy against a private test CA, covering gRPC, routing, TLS, post-quantum key exchange and its classical fallback, HTTP/3, streaming and backend outages. With both repositories checked out side by side, from `backend/`:

```sh
cargo build --examples --manifest-path ../kproxy/Cargo.toml
KPROXY_TEST_BINARY="$PWD/../kproxy/target/debug/kproxy" \
KPROXY_H3_TEST_BINARY="$PWD/../kproxy/target/debug/examples/h3-get" \
go test ./internal/platform -run '^TestKproxy' -count=1
```

## Deployment

The repository includes a FreeBSD Ansible playbook ([`deploy/kproxy.service/ansible.yaml`](deploy/kproxy.service/ansible.yaml)) and an rc script ([`rc.d/kproxy`](rc.d/kproxy)). On the host, the service directory holds:

```text
<APP>/bin/kproxy          binary
<APP>/env                 KPROXY_EDGE_ID, KPROXY_TOKEN and optional settings; root-owned, mode 0600
<APP>/ansible.yaml        the playbook
<APP>/rc.d/kproxy         rc script
```

The playbook installs a launcher that sources `env`, writes the access log to `/data/log/angelcloud/kproxy-access.log` and process messages to `/data/log/angelcloud/kproxy.log`, and runs kproxy under `daemon(8)`. Rotation must restart kproxy so it reopens the log; `copytruncate` can duplicate lines. Point [kproxy-logs-ingest](https://github.com/lemnicloud/kproxy-logs-ingest) at the access log.

`make deploy` cross-compiles a fresh binary, copies it to the host over SSH, backs up the installed binary, playbook and rc script, installs the binary atomically, runs the playbook, and checks `/readyz`. It needs `sudo` and `ansible-playbook` on the host and an existing `APP/env`. It never installs a compiler or loads pf rules.

```sh
make deploy HOST=admin@edge1.example.com APP=/data/srv/apps/kproxy.service
make deploy-prebuilt HOST=admin@edge1.example.com APP=/data/srv/apps/kproxy.service \
  BINARY=/absolute/path/to/kproxy    # deploy an existing FreeBSD binary
```

`HOST` is the SSH destination and `APP` is the service directory on the host; both are required. To avoid typing them, put them in an untracked `local.mk`, which the Makefile includes:

```make
HOST ?= admin@edge1.example.com
APP  ?= /data/srv/apps/kproxy.service
```

`make -n deploy` prints the commands without connecting. The deploy script refuses a binary whose ELF header does not match `TARGET`, and a host whose OS or architecture differs.

## Limits

- HTTP/3 early data is disabled. Extended CONNECT (WebSockets over HTTP/3) is not implemented; WebSockets use the HTTP/1.1 upgrade and gRPC uses HTTP/2.
- There is no on-disk queue, configuration cache or certificate file. A restarted proxy needs the backend before it can serve.
- The bridge and admin listeners must be loopback; startup refuses otherwise.
- kproxy is stateless by design. Changes should not add local state for routes, certificates or sessions.

## Project layout

```text
src/main.rs            options, listeners, admin endpoints
src/control.rs         backend gRPC client (Watch, Report, certificates, ACME)
src/state.rs           snapshot validation and routing state
src/proxy.rs           Pingora request pipeline, headers, access logs
src/pages.rs           static sites served from S3 volumes
src/quic.rs            HTTP/3 listener and loopback bridge
src/tls.rs             TLS configuration and certificate resolution
src/s3.rs              direct S3 streaming to runners
src/activity.rs        direct S3 admission through kproxy-logs-ingest
src/crowdsec.rs        CrowdSec bans and AppSec
src/anubis.rs          Anubis forward authentication
src/ondemand.rs        on-demand certificate lookups
src/compression.rs     response compression
proto/                 copies of the backend's edge and storage protocols
html/                  built-in pages
examples/h3-get.rs     HTTP/3 client used by the backend's end-to-end tests
scripts/               FreeBSD cross-build and deploy scripts
deploy/, rc.d/         Ansible playbook and rc script
tests/test_deploy.py   deploy script tests
```

## Contributing

Issues and pull requests are welcome. Keep changes focused, and run `make check` and `make test` before submitting. Protocol changes start in the backend; copy the updated files into `proto/` and confirm with `make proto-check`. Commit messages use a short imperative title and a plain body.

## Security

Please report vulnerabilities privately. See [SECURITY.md](SECURITY.md).

## License

BSD-3-Clause. See [LICENSE](LICENSE).
