# Xipholeptos Proxy

Xipholeptos is a lightweight egress-filtering forward proxy written in Go. It enforces
an allowlist of destinations, supports HTTP/1.1 and HTTP/2 (including WebSocket
and other HTTP upgrade flows), skips response caching, and allows operators to
control TLS policy (versions, cipher suites, curves).

## Features

- URL allowlist with host, suffix, HTTP path prefix, and optional regex rules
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

### Configuration File

See `config.example.yaml` for a complete, documented configuration. Key
sections include:

- `listen`: proxy and optional admin listener addresses/ports (admin used for metrics and token APIs)
- `allowlist`: host rules (optional per-host `mitm: false`), HTTP path prefixes, optional regex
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

