#!/usr/bin/env bash
# Bootstrap a local xipholeptos config on macOS. Idempotent. Does not start the proxy,
# does not touch the keychain, and does not overwrite an existing local.yaml.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TEMPLATE="${SCRIPT_DIR}/local.yaml.template"
CONFIG_DIR="${XIPHOLEPTOS_CONFIG_DIR:-${HOME}/.config/xipholeptos}"
CLIENT_ID="${XIPHOLEPTOS_CLIENT_ID:-local-dev}"
REPO="${XIPHOLEPTOS_REPO:-}"

die() {
  echo "error: $*" >&2
  exit 1
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required but was not found on PATH"
}

find_repo() {
  if [ -n "$REPO" ]; then
    return
  fi
  if [ -f "./go.mod" ] && [ -d "./cmd/xipholeptos" ]; then
    REPO="$(pwd)"
    return
  fi
  if [ -f "${SCRIPT_DIR}/../../go.mod" ] && [ -d "${SCRIPT_DIR}/../../cmd/xipholeptos" ]; then
    REPO="$(cd "${SCRIPT_DIR}/../.." && pwd)"
    return
  fi
  die "set XIPHOLEPTOS_REPO to a xipholeptos checkout (PR branch cursor/vo-23-egress-token-injector-3600)"
}

subst() {
  # $1=placeholder $2=value; prints substituted template text from stdin
  local placeholder="$1"
  local value="$2"
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    printf '%s\n' "${line//${placeholder}/${value}}"
  done
}

generate_ca() {
  local key="$1" crt="$2" cn="$3"
  if [ -f "$key" ] && [ -f "$crt" ]; then
    echo "keep existing CA ${crt}"
    return
  fi
  echo "generate CA ${cn}"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
  openssl req -new -x509 -key "$key" -out "$crt" -days 825 \
    -subj "/CN=${cn}" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"
  chmod 600 "$key" "$crt"
}

generate_leaf() {
  local key="$1" crt="$2" cn="$3" ca_crt="$4" ca_key="$5" extfile="$6"
  if [ -f "$key" ] && [ -f "$crt" ]; then
    echo "keep existing cert ${crt}"
    return
  fi
  echo "generate cert CN=${cn}"
  local csr
  csr="$(mktemp "${TMPDIR:-/tmp}/xip-csr.XXXXXX")"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$key"
  openssl req -new -key "$key" -out "$csr" -subj "/CN=${cn}"
  openssl x509 -req -in "$csr" -CA "$ca_crt" -CAkey "$ca_key" -CAcreateserial \
    -out "$crt" -days 825 -extfile "$extfile"
  rm -f "$csr" "${ca_crt}.srl" "$(dirname "$ca_crt")/$(basename "$ca_crt" .crt).srl"
  # openssl writes serial next to the CA cert by default name admin-ca.srl
  rm -f "${ca_crt%.*}.srl"
  chmod 600 "$key" "$crt"
}

need_cmd go
need_cmd openssl
[ "$(uname -s)" = "Darwin" ] || echo "warning: this bootstrap is written for macOS" >&2
[ -f "$TEMPLATE" ] || die "missing template ${TEMPLATE}"
find_repo
[ -f "${REPO}/go.mod" ] || die "XIPHOLEPTOS_REPO=${REPO} is not a Go module"
[ -d "${REPO}/cmd/xipholeptos" ] || die "XIPHOLEPTOS_REPO=${REPO} is missing cmd/xipholeptos"

echo "Go: $(go version)"
echo "repo: ${REPO}"
echo "config dir: ${CONFIG_DIR}"
echo "client id: ${CLIENT_ID}"

umask 077
mkdir -p "${CONFIG_DIR}/certs" "${CONFIG_DIR}/bin" "${CONFIG_DIR}/run"
chmod 700 "$CONFIG_DIR" "${CONFIG_DIR}/certs" "${CONFIG_DIR}/bin" "${CONFIG_DIR}/run"

echo "build binary"
( cd "$REPO" && go build -o "${CONFIG_DIR}/bin/xipholeptos" ./cmd/xipholeptos )
chmod 700 "${CONFIG_DIR}/bin/xipholeptos"

CERTS="${CONFIG_DIR}/certs"
generate_ca "${CERTS}/mitm-ca.key" "${CERTS}/mitm-ca.crt" "xipholeptos-local-mitm-ca"
generate_ca "${CERTS}/admin-ca.key" "${CERTS}/admin-ca.crt" "xipholeptos-local-admin-ca"

SERVER_EXT="$(mktemp "${TMPDIR:-/tmp}/xip-ext.XXXXXX")"
CLIENT_EXT="$(mktemp "${TMPDIR:-/tmp}/xip-ext.XXXXXX")"
cat > "$SERVER_EXT" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EOF
cat > "$CLIENT_EXT" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
EOF

generate_leaf "${CERTS}/admin-server.key" "${CERTS}/admin-server.crt" "127.0.0.1" \
  "${CERTS}/admin-ca.crt" "${CERTS}/admin-ca.key" "$SERVER_EXT"
generate_leaf "${CERTS}/admin-client.key" "${CERTS}/admin-client.crt" "${CLIENT_ID}" \
  "${CERTS}/admin-ca.crt" "${CERTS}/admin-ca.key" "$CLIENT_EXT"
rm -f "$SERVER_EXT" "$CLIENT_EXT" "${CERTS}/admin-ca.srl"

TOKEN_FILE="${CONFIG_DIR}/vault.token"
if [ ! -f "$TOKEN_FILE" ]; then
  : > "$TOKEN_FILE"
  echo "created empty ${TOKEN_FILE}"
else
  echo "keep existing ${TOKEN_FILE}"
fi
chmod 600 "$TOKEN_FILE"

LOCAL_YAML="${CONFIG_DIR}/local.yaml"
if [ -f "$LOCAL_YAML" ]; then
  echo "keep existing ${LOCAL_YAML}"
else
  echo "write ${LOCAL_YAML} from template"
  subst "__CONFIG_DIR__" "$CONFIG_DIR" < "$TEMPLATE" \
    | subst "__CLIENT_ID__" "$CLIENT_ID" \
    > "$LOCAL_YAML"
  chmod 600 "$LOCAL_YAML"
  echo "edit placeholders in ${LOCAL_YAML} before relying on credential injection"
fi

cat <<EOF

Bootstrap complete.

Start:
  ${CONFIG_DIR}/bin/xipholeptos --config ${LOCAL_YAML}

Stop:
  # Ctrl-C in that terminal, or:
  pkill -f '${CONFIG_DIR}/bin/xipholeptos --config ${LOCAL_YAML}'

Issue a client token (admin mTLS; do not paste the token into chat or logs):
  mkdir -p ${CONFIG_DIR}/run
  curl --cert ${CERTS}/admin-client.crt \\
       --key  ${CERTS}/admin-client.key \\
       --cacert ${CERTS}/admin-ca.crt \\
       -X POST https://127.0.0.1:9090/v1/tokens \\
       -o ${CONFIG_DIR}/run/issued-token.json
  chmod 600 ${CONFIG_DIR}/run/issued-token.json

Trust the MITM CA (print-only; this script does not run sudo or change the keychain):
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${CERTS}/mitm-ca.crt
  # user login keychain alternative:
  security add-trusted-cert -r trustRoot -k "\$HOME/Library/Keychains/login.keychain-db" ${CERTS}/mitm-ca.crt

AWS and other unmatched HTTPS destinations must work without trusting the MITM CA.
Trust the MITM CA only for intercepted hosts (Jira, GitHub, GitLab, Vault HTTPS, ...).

Fill these before injection will work:
  - ${TOKEN_FILE}  (pca-vault / Vault token, mode 0600)
  - placeholders still present in ${LOCAL_YAML}:
      __VAULT_BASE_URL__  __VAULT_PATH_TEMPLATE__
      __CRED_JIRA__ __CRED_GITHUB__ __CRED_GITLAB__ __CRED_VAULT__ __CRED_PRIVATECA__
  - KV contents for those credential ids (Jira authorization field, GitHub/GitLab token,
    Vault AppRole role_id + secret_id, privateca token)
EOF
