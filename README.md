# kproxy

Angelcloud's stateless reverse proxy. Pingora serves HTTP/1.1 and HTTP/2; Quinn
and h3 serve HTTP/3 over QUIC through an authenticated streaming loopback bridge
into the same Pingora request pipeline. Configuration and TLS assets arrive over
authenticated gRPC from the backend and are kept only in memory.

Design and migration details live in [`../docs/kproxy.md`](../docs/kproxy.md).

## Build

On a separate build machine, install a current Rust toolchain, a C compiler, CMake, pkgconf, protobuf (`protoc`),
and OpenSSL development files. On FreeBSD, the base OpenSSL headers and libraries
are sufficient. OpenSSL 3.5 or newer is required: kproxy sets post-quantum key exchange groups at startup and refuses to start without them (FreeBSD 15.1 base has 3.5). Build against them with `OPENSSL_NO_VENDOR=1 OPENSSL_LIB_DIR=/usr/lib OPENSSL_INCLUDE_DIR=/usr/include make build`. On other systems run `make build`. Run `make test` afterwards.

Deploy only the built binary to production. FreeBSD uses its existing base OpenSSL libraries for TCP TLS. HTTP/3 and outbound TLS use AWS-LC, compiled from C and linked statically; no Rust/Cargo, CMake, or other build packages are required on the production host. Cross-compiling from macOS requires a matching FreeBSD sysroot and LLVM/lld, including LLVM ar/ranlib for CMake dependencies.

`Cargo.lock` pins dependencies. `proto/edge.proto` mirrors the backend protocol;
`make proto-check` checks for drift. Run `make proto` in the backend to regenerate
its Go bindings after changing both copies.

## Deploy an existing edge

From this directory:

```sh
make deploy
```

This builds a fresh FreeBSD amd64 release binary locally, uploads it to
`edge.lemniskett.moe`, backs up the installed binary/playbook/rc script under
`/data/srv/apps/kproxy.service/data/backup-<UTC time>.<suffix>/`, and installs the
binary with an atomic rename. It runs the existing Ansible playbook with sudo,
checks service status and waits for `/readyz`. Credentials stay in the existing
remote `env`; no credentials are copied or printed. SSH and passwordless sudo,
Ansible and the configured edge environment must already exist on the host.
The helper never installs a compiler on production or loads PF rules.

On macOS, prepare the local build tools once:

```sh
brew install llvm lld cmake protobuf
rustup target add x86_64-unknown-freebsd
```

The first cross-build downloads the FreeBSD `base.txz`, verifies its SHA-256
against the release MANIFEST and caches only its build headers/libraries under
`${XDG_CACHE_HOME:-$HOME/.cache}/angelcloud/kproxy/`. Subsequent builds reuse it.
Defaults are `TARGET=x86_64-unknown-freebsd` and `FREEBSD_RELEASE=15.1-RELEASE`.
Use `make build-freebsd` to build without contacting the edge. `make build`
continues to produce a native release binary for local development.

Override `HOST`, `APP`, `TARGET`, `FREEBSD_RELEASE`, `SYSROOT` or
`CARGO_TARGET_DIR` when needed. Cross-tool overrides are `CLANG`, `LLD` and
`LLVM_AR` environment variables. For an already-built executable, explicitly use:

```sh
make deploy-prebuilt BINARY=/absolute/path/to/kproxy HOST=edge.lemniskett.moe
```

The prebuilt target validates the FreeBSD ELF architecture before connecting and
checks the remote OS/architecture before replacing files. It never deploys a
native macOS/Linux executable. A failed upload/playbook/readiness check returns
failure; the previous files remain in the printed backup directory. Temporary
upload files are cleaned on success and failure. `make -n deploy` previews the
commands without building or connecting. `make test-deploy` runs isolated
orchestration tests with Python 3 and mock SSH/SCP, without contacting production.

## Run

Provide `KPROXY_EDGE_ID` and `KPROXY_TOKEN` in the environment. `KPROXY_BACKEND`
defaults to `http://127.0.0.1:7443`; a bare `host:port` also defaults to plaintext.
The backend edge record must have `driver=kproxy` and `token_hash` set to the
lowercase SHA-256 hex digest of the token. Generate a token with at least 32 bytes
of randomness and keep it in an operator-managed credential file, outside the
proxy's working state. Rotate by replacing the backend hash and restarting the
proxy with the replacement credential. A revoked watch loses access within one
poll interval.

Plaintext gRPC is the default. A bare address or `http://` uses plaintext and
`https://` uses TLS, including for private/WireGuard targets. For a private CA set
`KPROXY_CA_FILE`. The shared backend listener supports optional TLS; selecting
HTTPS still requires certificate verification and never falls back to HTTP.

Defaults: TCP 80 (HTTP), TCP 443 (HTTPS), UDP 443 (HTTP/3), loopback TCP 9088
(internal QUIC bridge), loopback TCP 9090 (status). Override with `--http`,
`--https`, `--quic`, `--bridge` and `--admin`. Bridge/admin must remain loopback.
`Alt-Svc` advertises the configured QUIC port after the UDP listener starts.

Access logs are JSON lines on stdout, compatible with `kproxy-logs-ingest`; process
messages go to stderr. Logs must be captured by a supervisor/collector. The
proxy has no on-disk queue, configuration cache, certificate files, or database.
An already-running proxy keeps serving during a backend outage. A restarted one
requires a backend snapshot before becoming ready.

## Pages

Edit `html/4xx.html` (unknown host), `html/403.html` (service security denial),
`html/5xx.html` (unavailable/upstream error),
and `html/secret.txt` (the exact `/.well-known/secret.txt` response). They are
compiled into the binary with `include_str!`; rebuild to publish edits. The HTML
is ordinary UTF-8, not a JSON-escaped string. Application-generated error responses
pass through. CrowdSec IP bans and AppSec denials use the forbidden page with
HTTP 403 and `Cache-Control: no-store`; S3 keeps its XML error responses.

## FreeBSD service

Copy the playbook, `rc.d/`, and the built binary to
`/data/srv/apps/kproxy.service/`, placing the binary at `bin/kproxy`.
Create a root-owned `env` file with `KPROXY_EDGE_ID` and `KPROXY_TOKEN`
(mode 0600). Set `KPROXY_BACKEND` only to override its local plaintext default. Run the playbook after stopping the old listener during
cutover. The firewall block is syntax-validated but never automatically loaded.
The playbook accepts a prebuilt binary, tracks binary/environment checksums, and waits for `/readyz` after starting the service. Changing `env` and rerunning the playbook restarts kproxy.
The service supervisor captures `kproxy-access.log` and `kproxy.log` under
`/data/log/angelcloud`; point the existing collector at the new access log.

ACME challenge responses are fetched directly from the backend through an
authenticated gRPC call. The edge does not proxy console/API or S3 requests to
the backend; `console_upstream` has been removed from the edge collection.

Split request `Cookie` fields are joined in order with `; ` before forwarding to
HTTP/1.1 upstreams and before HTTP/3 crosses the loopback bridge. Cookie values
remain opaque. Response `Set-Cookie` fields stay separate, and both directions
remain redacted in access logs. Rebuild and restart the edge binary to publish
changes to this behavior; application images and runtimes do not need rebuilding.

Public Traffic uses typed operator profiles from `edge_configs`. Native
`crowdsec_ip` and `appsec` profiles compile to service-only HTTP policy. Legacy
Caddy payloads remain inert and selected legacy entries are removable in the UI.
See [service traffic](../docs/service-traffic.md) for profile options, environment
variables, capability rollout, body limits, and failure behavior.

## Verification

`cargo test --all-targets` covers negotiation, route boundaries, snapshot rejection,
client-IP trust and embedded pages. Build `cargo build --examples`, then run in
`backend/`:

```sh
KPROXY_TEST_BINARY="$PWD/../kproxy/target/debug/kproxy" \
KPROXY_H3_TEST_BINARY="$PWD/../kproxy/target/debug/examples/h3-get" \
go test ./internal/platform -run '^TestKproxy' -count=1
```

This exercises a real gRPC connection and proxy process, upstream routing, HTTP,
TLS, post-quantum key exchange and its classical fallback on HTTP/2 and HTTP/3, HTTP/3 with certificate verification, split Cookie forwarding, separate
Set-Cookie responses, streaming, headers, log redaction and
backend-outage behavior. The test uses a private test CA, never public ACME.

## Anubis forward authentication

`KPROXY_ANUBIS_ADDRESS` (or `--anubis-address`) configures the shared private
Anubis **IP:port**, default `127.0.0.1:8923`. This is an HTTP connection; use a
private address reachable from the ingress network namespace. On the production
FreeBSD edge, the environment file is `/data/srv/apps/kproxy.service/env`.
Anubis runs separately with `-target=` and `PUBLIC_URL` unset. Its policy must
set `status_codes: { CHALLENGE: 200, DENY: 403 }`.

Anubis is an `edge_configs` profile with `kind: "anubis"` and `config: {"mode":"forward_auth"}`.
It is seeded with `default_enabled: false`. Select it through the existing
**Public traffic** profile cards, or PATCH
`/api/collections/services/records/{id}` with an `edge_configs` list containing
its profile ID (preserving any other selected profiles). There is no separate
service boolean or special frontend control. The catalog reports availability
from serving edges' `anubis` capability, and existing selection validation
prevents unsupported or conflicting profiles. Anubis always fails closed;
CrowdSec fallback options do not change its behavior.

The selected profile applies immediately to the service address, active custom
domains and its path routes. Private/worker services and S3 have no public
service route to protect. An upgrade migration converts any previously enabled
`anubis_enabled` settings to profile selections and removes that service field.

Platform domain verification and ACME run first. For enabled routes,
`/.within.website/` and descendants stream directly to Anubis, with the customer
Host, trusted X-Real-IP, original URI and all response Set-Cookie fields retained.
Other requests use a bodyless GET to
`/.within.website/x/cmd/anubis/api/check`. Only Cookie/User-Agent are copied;
original method, URI including query, hostname and scheme are supplied in
X-Forwarded-* headers. Client X-Original-URI is never copied into the check.
Only 2xx permits the original request through the existing CrowdSec/application
proxy. A 401 returns a no-store 303 to the same hostname's challenge page, with
the complete original path/query percent-encoded as one `redir` parameter. A
403 returns the ingress forbidden page. Other statuses/connection failures are
502; the three-second authentication timeout is 504. Protection fails closed.

A challenged first POST becomes a GET for the browser challenge. The visitor
must submit the POST again after solving it; ingress never replays mutations.
Deploy kproxy with the Anubis capability before enabling a service. Backend
snapshots require that capability; old edges cannot accept an enabled policy.

Verification: build a native proxy with `cargo build --locked`, then run from
`../backend` with `KPROXY_TEST_BINARY=/absolute/path/to/kproxy/target/debug/kproxy
go test ./internal/platform -run 'Test(AnubisServiceSettingSnapshotAndActivity|KproxyAnubisEndToEnd)$'`.
The real-process test uses a mock Anubis to verify disabled/enabled services,
service/custom hostnames, a cookie challenge round trip with nested query values,
bodyless authentication and exact POST replay, 403 denial, unexpected auth
status, timeout, connection refusal and domain-verification bypass. The snapshot
and API test checks opt-in profile defaults, hostname coverage and activity attribution.
