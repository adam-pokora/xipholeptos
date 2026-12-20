# Xipholeptos Proxy

Xipholeptos is a lightweight egress-filtering forward proxy written in Go. It enforces
an allowlist of destinations, supports HTTP/1.1 and HTTP/2 (including WebSocket
and other HTTP upgrade flows), skips response caching, and allows operators to
control TLS policy (versions, cipher suites, curves).

## Features

- URL allowlist with host, suffix, HTTP path prefix, optional regex rules, and `unmatched: allow` to forward unknown destinations
- Explicit HTTP forward proxying with CONNECT tunnelling for HTTPS
- Optional CONNECT MITM (local CA + ECDSA P-256 leaf minting; per-host `mitm: false` opaque bypass)
- Per-client short-lived `xip_` proxy tokens (admin issue API; 407 + Basic/Bearer challenges)
- Pluggable `credential_provider` (pca-vault KV v2 via `X-Vault-Token` file)
- Upstream credential injection: bearer, static header, query (body deferred; upgrades → 501)
- HTTP/2 on the proxy listener; MITM/injected upstream forced to HTTP/1.1 in v1
- No caching of upstream responses
- Configurable outbound transport timeouts and connection pooling
- TLS policy builder for both listener and client transports
- Structured logging with selectable level and output format
- Optional Prometheus-style metrics endpoint on a dedicated admin listener

## Building

```bash
go build ./cmd/xipholeptos
```

## Running

```bash
go run ./cmd/xipholeptos --config ./config.example.yaml
```

The proxy listens on the configured address/port (defaults to `0.0.0.0:3128`).
Provide an explicit configuration file to set allowlist entries and tuning
parameters.

On macOS, teammates can bootstrap a local config with:

```bash
bash examples/macos/bootstrap.sh
```

See `examples/macos/README.md`. Do not commit generated certs, `vault.token`, or a filled `local.yaml`.

### Configuration File

See `config.example.yaml` for a complete, documented configuration. Key
sections include:

- `listen`: proxy and optional admin listener addresses/ports (admin used for metrics and token APIs)
- `allowlist`: host rules (optional per-host `mitm: false`), HTTP path prefixes, optional regex, `unmatched` (`deny` default, or `allow`)
- `https`: MITM interception (`mitm_ca_cert_file` / `mitm_ca_key_file`, leaf TTL); disabled by default
- `client_auth`: per-client short-lived `xip_` tokens (admin bootstrap authenticators)
- `credential_provider`: pluggable pca-vault KV v2 fetch (`X-Vault-Token` file; optional transport mTLS)
- `upstream_policy` / `clients` / `upstreams`: inject rules (bearer / static / query; body deferred)
- `transport`: outbound dial/keepalive/idle connection settings
- `tls`: TLS versions, cipher suites, and curves
- `logging`: level (`debug|info|warn|error`) and format (`json|text`)
- `metrics`: enable/disable Prometheus metrics on the admin listener

Environment variables may override configuration values using the `XIPHOLEPTOS_*`
prefix (see `internal/config` for details).

### Client tokens and the admin listener

Clients obtain a token from the admin listener and send it to the proxy as
`Proxy-Authorization: Bearer xip_…` (or Basic with the token as password).
Bootstrap authenticators and the transport each needs:

- `kubernetes_sa_jwt`: `Authorization: Bearer <projected SA JWT>`; verified against
  `jwks_url` (https, optional `jwks_ca_file` / `jwks_token_file`), `issuer` and `audience`.
  client_id is the JWT `sub` (`system:serviceaccount:<ns>:<name>`).
- `mtls`: requires `listen.admin_tls` with `client_ca_file`; client_id is the cert CN or SPIFFE URI.
  The admin listener requests but does not require a client cert, so JWT callers can share it.
- `unix_peercred`: requires `listen.admin_unix_socket` (mode 0660); client_id is `uid:<uid>`.

Admin token API (callers may only act on their own client_id):

- `POST /v1/tokens`, `POST /v1/clients/{client_id}/tokens`: issue (returns `id`, `token`, `expires_at`)
- `GET /v1/clients/{client_id}/tokens`: list unexpired tokens (ids only, never plaintext)
- `DELETE /v1/clients/{client_id}/tokens/{id}`: revoke

Expired token hashes are purged every minute.

### Injection policy

- Clients not listed in `clients[]` (and all traffic when `client_auth` is off) get no
  upstream credentials; `upstream_policy` then decides passthrough versus 403.
- A rule that matches an `http://` request is refused (403) unless it sets `inject.allow_plaintext: true`.
- `credential.mode` defaults to `kv_field`: the proxy injects a stored KV field. `mode: approle`
  reads `role_id` and `secret_id` from that KV secret, logs into the destination Vault
  (`POST /v1/auth/{approle_mount}/login` on the matched request host), and injects the minted
  short-lived token. Proxy clients still send only their `xip_` token.
- `allowlist.unmatched: allow` forwards destinations that match no allowlist rule. Unlisted HTTPS CONNECT stays an opaque tunnel; listed hosts still follow MITM policy so inject rules can run.
- No matching rule under `deny_unmatched` / `require_upstream_rule`: 403. Credential provider
  unreachable, sealed or 5xx: 503. Secret denied, missing or empty: 502. Upstream 401 is passed through.

## Metrics

When `metrics.enabled` is `true` and an admin listener is configured, Xipholeptos
exposes Prometheus-format counters at `/metrics` on the admin port.

## Testing

```bash
go test ./...
```

Tests cover configuration loading, allowlist matching, HTTP forwarding,
CONNECT tunnelling, WebSocket upgrades, TLS policy building, logging options,
metrics counters, and transport tuning.

