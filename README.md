# kproxy

The stateless edge proxy for **angelcloud**, a self-hosted PaaS that runs each service in its own FreeBSD jail.

`kproxy` terminates HTTP/1.1, HTTP/2 and HTTP/3 on ports 80 and 443, routes requests to service cells, and serves TLS with certificates supplied by the backend. It keeps **no configuration, certificates, or routes on disk**. The backend owns desired state, ACME issuance and renewal, and encrypted certificate storage; the proxy receives complete snapshots over authenticated gRPC and keeps them in memory.

Pingora handles HTTP/1.1 and HTTP/2. Quinn and `h3` handle HTTP/3 over QUIC through a loopback-only bridge into the same Pingora request pipeline. HTTP/3 and outbound TLS use statically linked AWS-LC; TCP TLS uses the platform OpenSSL.

Design and migration details live in [`kproxy.md`](../docs/kproxy.md). Service traffic profiles are documented in [`service-traffic.md`](../docs/service-traffic.md).

## How it works

```text
Internet ──HTTP/1.1, HTTP/2, HTTP/3──► kproxy ──► service cells
                                          ▲
                                          │ gRPC Watch: routes, TLS, trust policy
                                          │ gRPC Report: applied revision, errors
                                       backend
```

- **Snapshots.** `Watch` sends a complete, content-hashed snapshot: routes, custom domains, S3 routes, trust policy and certificate references. kproxy validates the whole snapshot and swaps it in atomically. In-flight requests keep the snapshot they started with.
- **Certificates.** With protocol 2, the snapshot carries certificate hashes; kproxy fetches only the pairs it does not already hold. It never writes keys to disk. Certificate failures are isolated and reported, not fatal to the snapshot.
- **Outages.** A running proxy keeps serving its last valid snapshot during a backend outage. A restarted proxy stays unready until the backend supplies a snapshot, because it has no local cache.
- **ACME.** HTTP-01 challenge lookups go to the backend through an authenticated gRPC call; the backend decides which domains are eligible.
- **Credentials.** Edge credentials are a shared secret in the proxy's protected environment; the backend stores only a SHA-256 hash of it. Rotate by replacing the backend hash and restarting the proxy.

## Requirements

To build:

- A current Rust toolchain (edition 2024).
- A C compiler, CMake, `pkgconf`, `protoc`, and OpenSSL development files.
- **OpenSSL 3.5 or newer.** kproxy configures post-quantum key exchange groups (`X25519MLKEM768` and classical fallbacks) at startup and refuses to start without them. FreeBSD 15.1 base OpenSSL qualifies.

On FreeBSD, the base OpenSSL headers work:

```sh
OPENSSL_NO_VENDOR=1 OPENSSL_LIB_DIR=/usr/lib OPENSSL_INCLUDE_DIR=/usr/include make build
```

On other systems, `make build` is enough. Production needs only the binary and the base OpenSSL libraries — not Rust, Cargo, CMake or a compiler.

## Build

```sh
make build          # native release binary for local development
make test           # Rust tests plus deployment-script tests
make check          # rustfmt and clippy, warnings denied
make proto-check    # protocol copies match the backend
```

`Cargo.lock` pins dependencies. `proto/edge.proto` and `proto/storage.proto` mirror the backend's copies; after changing both, run `make proto` in the backend to regenerate Go bindings.

### Cross-compiling for FreeBSD

```sh
make build-freebsd
```

The default target is `x86_64-unknown-freebsd` on FreeBSD 15.1. The first build downloads the matching FreeBSD `base.txz`, verifies it against the release `MANIFEST`, and caches only build headers and libraries under `${XDG_CACHE_HOME:-$HOME/.cache}/angelcloud/kproxy/`. Later builds reuse the cache.

On macOS, prepare the tools once:

```sh
brew install llvm lld cmake protobuf
rustup target add x86_64-unknown-freebsd
```

Override `TARGET`, `FREEBSD_RELEASE`, `SYSROOT`, or `CARGO_TARGET_DIR` as needed. `CLANG`, `LLD` and `LLVM_AR` override the cross tools.

## Run

```sh
export KPROXY_EDGE_ID="<edge record id>"
export KPROXY_TOKEN="<at least 32 random bytes>"
export KPROXY_BACKEND="http://127.0.0.1:7443"
kproxy
```

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--backend` | `KPROXY_BACKEND` | `http://127.0.0.1:7443` | Backend gRPC URL; `https://` enables verified TLS |
| `--edge-id` | `KPROXY_EDGE_ID` | required | Edge record ID |
| `--token` | `KPROXY_TOKEN` | required | Edge credential, at least 32 characters |
| `--ca-file` | `KPROXY_CA_FILE` | system pool | CA bundle for a private backend CA |
| `--http` | `KPROXY_HTTP` | `[::]:80` | HTTP listener |
| `--https` | `KPROXY_HTTPS` | `[::]:443` | HTTPS listener |
| `--quic` | `KPROXY_QUIC` | `[::]:443` | HTTP/3 UDP listener |
| `--bridge` | — | `127.0.0.1:9088` | Loopback QUIC-to-Pingora bridge; must stay loopback |
| `--admin` | — | `127.0.0.1:9090` | Health and metrics listener; must stay loopback |

Plaintext gRPC is the default, including over WireGuard and private networks. A bare address or `http://` uses plaintext; `https://` selects verified TLS. Set `KPROXY_CA_FILE` for a private CA. It never silently falls back to plaintext when HTTPS is requested.

The backend's edge record must have `driver=kproxy`, a `region`, and `token_hash` set to the lowercase SHA-256 hex digest of the token. An edge without a region receives no snapshot. Generate the token with at least 32 random bytes and keep it in a root-owned credential file (`0600`), outside the proxy's working state.

`Alt-Svc` advertises the configured QUIC port once the UDP listener is up.

## Traffic behavior

- **Routing.** Only public `web` services get hosts. Routes are matched by exact host or a one-label wildcard, case-insensitively. Requests balance across ready cells by active requests with bounded connection failover. Worker and private services get no public route.
- **Path routes.** Service routes (`/api` → another web service) are resolved at the edge, with optional path stripping, exact matches and longest-prefix ordering.
- **S3.** Opted-in namespaces use authenticated direct runner streams; ListBuckets is a backend metadata RPC. S3 hosts are not proxied to the backend.
- **Headers.** Forwarding headers, identity headers, security headers, compression and editable error pages are built in. Split `Cookie` fields are joined in order with `; ` for HTTP/1.1 upstreams and across the HTTP/3 bridge; `Set-Cookie` fields stay separate in both directions. Cookie values are never parsed or logged.
- **Public traffic profiles.** Typed operator profiles from `edge_configs` provide CrowdSec IP bans, AppSec inspection, and Anubis forward authentication. Legacy Caddy payloads are inert. Profiles apply to the service hostname, custom domains and its routes.
- **Built-in pages.** `html/4xx.html`, `html/403.html`, `html/5xx.html` and `html/secret.txt` are compiled in with `include_str!`; rebuild to publish edits. Application error responses pass through unchanged.
- **Logs.** Access logs are JSON lines on stdout in the Caddy shape, with trusted tenant and service fields; process messages go to stderr. Cookies and credentials are redacted. `kproxy-logs-ingest` tails the file and delivers it to VictoriaLogs.
- **Health.** `GET /healthz`, `/readyz` and `/metrics` on the loopback admin listener. Readiness reports the applied snapshot revision and HTTP/3 state without exposing credentials or certificates.

## Embedded pages

| File | Used for |
|---|---|
| `html/4xx.html` | Unknown host |
| `html/403.html` | Security policy denial (CrowdSec, AppSec) |
| `html/5xx.html` | No upstream or upstream failure |
| `html/secret.txt` | Exact `/.well-known/secret.txt` response |

The files are ordinary UTF-8, not JSON-escaped strings. Rebuild the binary after editing them.

## Anubis forward authentication

Anubis is enabled per service through an `edge_configs` profile with `kind: "anubis"` and `config: {"mode":"forward_auth"}`. The proxy talks to a shared Anubis instance over HTTP on a private address (`KPROXY_ANUBIS_ADDRESS`, default `127.0.0.1:8923`); the proxy does not embed Anubis.

Platform domain verification and ACME run first. For protected routes, `/.within.website/` and descendants stream to Anubis with the customer host, trusted client IP and original URI. Other requests use a bodyless check request; only `Cookie` and `User-Agent` are copied. A 2xx admits the request, a 401 redirects to the challenge page, and a 403 returns the forbidden page. Timeouts and unexpected statuses fail closed. A challenged first POST becomes a GET; the visitor must submit the POST again after solving the challenge because the edge never replays mutations.

Deploy a kproxy build with the Anubis capability before enabling the profile; snapshots require it. See [`service-traffic.md`](../docs/service-traffic.md) for the complete contract.

## Deploy

The repository includes a FreeBSD Ansible playbook and an `rc.d` script. `make deploy` builds a fresh FreeBSD binary, uploads it, backs up the installed binary and playbook, installs the binary atomically, runs the playbook, and waits for `/readyz`. The helper never installs a compiler or loads PF rules.

```sh
make deploy HOST=your-edge.example.com APP=/srv/apps/kproxy.service
```

`HOST` and `APP` default to the maintainers' development environment; pass your own. An existing `APP/env` file with `KPROXY_EDGE_ID` and `KPROXY_TOKEN` is required. To deploy an already-built binary:

```sh
make deploy-prebuilt BINARY=/absolute/path/to/kproxy HOST=your-edge.example.com
```

`make -n deploy` prints the commands without connecting. `make test-deploy` runs the deployment orchestration tests with a mock SSH/SCP environment.

On the host, the playbook expects:

```
<APP>/bin/kproxy          binary
<APP>/env                 credentials, root-owned, mode 0600
<APP>/ansible.yaml        this playbook
<APP>/rc.d/kproxy         rc script
```

Logs are written under `/data/log/angelcloud` by the supervisor (`kproxy-access.log`, `kproxy.log`). The access log is append-only from kproxy's point of view; external rotation must reopen the writer (a supervised restart), and `copytruncate` can duplicate lines. Point `kproxy-logs-ingest` at the access log.

For a first installation, see [`install.md`](../docs/install.md). For binary/config updates, see [`deploy.md`](../docs/deploy.md).

## Verification

```sh
cargo test --all-targets
```

The Rust suite covers protocol negotiation, route boundaries, snapshot rejection, client-IP trust, cookie handling, log redaction and embedded pages.

The backend runs a real proxy against a private test CA for end-to-end coverage. From `backend/`:

```sh
cargo build --examples --manifest-path ../kproxy/Cargo.toml
KPROXY_TEST_BINARY="$PWD/../kproxy/target/debug/kproxy" \
KPROXY_H3_TEST_BINARY="$PWD/../kproxy/target/debug/examples/h3-get" \
go test ./internal/platform -run '^TestKproxy' -count=1
```

This exercises gRPC, routing, TLS, post-quantum key exchange (and its classical fallback), HTTP/3 with certificate verification, split cookies, streaming, headers, log redaction and backend-outage behavior. It never uses public ACME.

## Limits and notes

- HTTP/3 early data is disabled. Extended CONNECT / WebSockets over HTTP/3 are not implemented; WebSockets use HTTP/1.1 upgrade and gRPC uses HTTP/2.
- There is no on-disk queue, configuration cache or certificate file. A restarted proxy needs the backend before it can serve.
- The bridge and admin listeners must remain loopback; startup refuses otherwise.
- The proxy is stateless by design. Do not add local state for routes, certificates or sessions.

## Related repositories

| Repository | Role |
|---|---|
| `backend` | Desired state, certificates, ACME, edge records |
| `runner` | Cells and direct S3 streams |
| `kproxy-logs-ingest` | Access-log shipping to VictoriaLogs |
| `frontend` | Console, including public-traffic profile selection |
| `docs` | Design documents and runbooks |

## License

BSD-3-Clause. See [LICENSE](LICENSE).
