#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="$1"
BUNDLE_PATH="$2"
HOST_BUNDLE="$3"
ECH_INIT_BIN="$4"

mkdir -p "$STATE_DIR" "$(dirname "$BUNDLE_PATH")"
chmod 0700 "$STATE_DIR"
umask 077

credential_dir="${CREDENTIALS_DIRECTORY:-}"
cert_credential=""
key_credential=""

if [[ -n "$credential_dir" ]]; then
  cert_credential="$credential_dir/proxy-ca-cert"
  key_credential="$credential_dir/proxy-ca-key"
fi

regular_credential() {
  [[ -n "$1" && -f "$1" && ! -L "$1" ]] || {
    echo "agent-sandbox proxy: credential is not a regular non-symlink file" >&2
    return 1
  }
}

atomic_copy() {
  local temporary
  temporary="$(mktemp "${2}.tmp.XXXXXX")"
  cp -- "$1" "$temporary"
  chmod 0600 "$temporary"
  mv -f -- "$temporary" "$2"
}

reject_ca() {
  echo "agent-sandbox proxy: $1" >&2
  exit 1
}

validate_ca_pair() {
  local cert="$1" key="$2" cert_text cert_public key_public
  openssl x509 -in "$cert" -noout -checkend 0 >/dev/null ||
    reject_ca "CA certificate is unreadable or expired"
  cert_text="$(openssl x509 -in "$cert" -noout -text)" ||
    reject_ca "CA certificate cannot be decoded"
  grep -Fq 'CA:TRUE' <<<"$cert_text" ||
    reject_ca "certificate is not a CA (basicConstraints lacks CA:TRUE)"
  grep -Fq 'Certificate Sign' <<<"$cert_text" ||
    reject_ca "CA certificate may not sign certificates (keyUsage lacks keyCertSign)"
  cert_public="$(openssl x509 -in "$cert" -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum)" ||
    reject_ca "CA certificate public key is unreadable"
  # The empty passphrase fails an encrypted key instead of prompting for one.
  key_public="$(openssl pkey -in "$key" -passin pass: -pubout -outform DER | sha256sum)" ||
    reject_ca "CA private key is unreadable or encrypted"
  [[ "$cert_public" == "$key_public" ]] ||
    reject_ca "CA private key does not match the certificate"
}

cert_state="$STATE_DIR/proxy-ca-cert.pem"
key_state="$STATE_DIR/proxy-ca.key"

if [[ -n "$cert_credential" || -n "$key_credential" ]]; then
  regular_credential "$cert_credential"
  regular_credential "$key_credential"
  atomic_copy "$cert_credential" "$cert_state"
  atomic_copy "$key_credential" "$key_state"
elif [[ ! -f "$cert_state" || -L "$cert_state" || ! -f "$key_state" || -L "$key_state" ]]; then
  temporary_key="$(mktemp "$STATE_DIR/ca-key.XXXXXX")"
  temporary_cert="$(mktemp "$STATE_DIR/ca-cert.XXXXXX")"
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 3650 \
    -subj '/CN=agent-sandbox interception CA' \
    -addext 'basicConstraints=critical,CA:true,pathlen:1' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -keyout "$temporary_key" -out "$temporary_cert" >/dev/null 2>&1
  chmod 0600 "$temporary_key" "$temporary_cert"
  mv -f -- "$temporary_key" "$key_state"
  mv -f -- "$temporary_cert" "$cert_state"
fi

validate_ca_pair "$cert_state" "$key_state"
chmod 0600 "$cert_state" "$key_state"

temporary_bundle="$(mktemp "${BUNDLE_PATH}.tmp.XXXXXX")"
{
  [[ -f "$HOST_BUNDLE" ]] && cat -- "$HOST_BUNDLE"
  cat -- "$cert_state"
} > "$temporary_bundle"
chmod 0644 "$temporary_bundle"
mv -f -- "$temporary_bundle" "$BUNDLE_PATH"

"$ECH_INIT_BIN" --init-ech-state-only --ech-state-dir "$STATE_DIR"

