# xipholeptos macOS bootstrap

Use this directory so teammates can configure xipholeptos on their own Macs. The proxy code lives on PR branch `cursor/vo-23-egress-token-injector-3600` (https://github.com/adam-pokora/xipholeptos/pull/1). That branch is not on `main` yet, so clone/fetch that branch before bootstrapping.

## Prerequisites

- macOS
- Go (module requires 1.24+)
- OpenSSL (`openssl` on PATH; LibreSSL from macOS is usually enough)
- A checkout of this branch
- No shared team certs: the script creates **new** local CAs

## One command

From the xipholeptos checkout:

```bash
bash examples/macos/bootstrap.sh
```

Optional:

```bash
XIPHOLEPTOS_CLIENT_ID=your-name XIPHOLEPTOS_CONFIG_DIR="$HOME/.config/xipholeptos" bash examples/macos/bootstrap.sh
```

The script is safe to re-run. It will not overwrite an existing `local.yaml`, will not replace existing certs, and will not start or stop a running proxy. It prints keychain trust commands and does not run `sudo` or modify the keychain.

## What to customize

After the first run, edit `~/.config/xipholeptos/local.yaml` and replace:

| Placeholder | Meaning |
| --- | --- |
| `__VAULT_BASE_URL__` | Credential provider. Team Vault: `https://login.venari-capital.com`. Local pca-vault: `http://127.0.0.1:8200`. |
| `__VAULT_PATH_TEMPLATE__` | KV v2 path. Team default: `/v1/saas/data/{credential_id}`. |
| `__CRED_JIRA__` / `__CRED_GITHUB__` / `__CRED_GITLAB__` / `__CRED_VAULT__` / `__CRED_PRIVATECA__` | KV credential ids, e.g. `saas/jira`. |

Also:

1. Put the Vault/pca-vault token in `~/.config/xipholeptos/vault.token` (mode `0600`). The script creates an empty file only.
2. Ask for KV secrets at those paths. Jira uses field `authorization`. GitHub/GitLab/privateca use field `token`. Vault uses **AppRole**: the KV secret must contain `role_id` and `secret_id`. To inject a stored Vault token instead, set `mode: kv_field` on the vault upstream.
3. Keep `clients[].id` equal to the admin client cert CN (`XIPHOLEPTOS_CLIENT_ID`, default `local-dev`). If you change the id after certs exist, regenerate `certs/admin-client.*` or minting will 403.

`unix_peercred` does not work on Darwin; admin token issue uses mTLS.

## Start, token, smoke test

```bash
~/.config/xipholeptos/bin/xipholeptos --config ~/.config/xipholeptos/local.yaml
```

Issue a token with the printed `curl` (admin listener `https://127.0.0.1:9090`). Do not echo the token.

```bash
# no token → 407
curl -sS -o /dev/null -w '%{http_code}\n' -x http://127.0.0.1:3128 https://sts.amazonaws.com/

# AWS pass-through: public CA, no MITM CA required
TOKEN=$(cat ~/.config/xipholeptos/run/client.token)   # after you save the issued token
curl -sS -o /dev/null -w '%{http_code}\n' \
  --proxy http://127.0.0.1:3128 \
  --proxy-header "Proxy-Authorization: Bearer ${TOKEN}" \
  https://sts.amazonaws.com/

# Injected HTTPS needs the MITM CA
curl -sS -o /dev/null -w '%{http_code}\n' \
  --proxy http://127.0.0.1:3128 \
  --proxy-header "Proxy-Authorization: Bearer ${TOKEN}" \
  --cacert ~/.config/xipholeptos/certs/mitm-ca.crt \
  https://api.github.com/
```

Until the Vault token and KV secrets exist, injected requests typically return **503** (`credential provider unavailable`) or **502**.

## Trust notes

- Print the keychain command from the script; do not assume it has been run.
- Trust `mitm-ca.crt` only for MITM hosts (Jira, GitHub, GitLab, `login.venari-capital.com`).
- **AWS must not need the MITM CA.** Those hosts are `mitm: false`. Unlisted HTTPS is also opaque while `allowlist.unmatched: allow`.
- Do not share `certs/*.key`, `vault.token`, or issued `xip_` tokens.
- Do not commit `local.yaml`, `vault.token`, or generated certs.
