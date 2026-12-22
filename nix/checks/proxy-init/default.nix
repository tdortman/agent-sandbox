{
  pkgs,
  ...
}:
let
  echInit = pkgs.writeShellApplication {
    name = "proxy-ech-init-regression";
    runtimeInputs = [ pkgs.coreutils ];

    text = ''
      set -euo pipefail
      [[ "$#" == 3 ]] || exit 1
      [[ "$1" == "--init-ech-state-only" ]] || exit 1
      [[ "$2" == "--ech-state-dir" ]] || exit 1
      state="$3"
      mkdir -p "$state"
      printf '%s\n' "$*" >> "$state/ech-init-args"
      : > "$state/ech-config-list"
    '';
  };
  proxyInit = pkgs.writeShellApplication {
    name = "proxy-init-regression";

    runtimeInputs = [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.openssl
    ];

    text = builtins.readFile ../../modules/nixos/agent-sandbox/proxy-init.sh;
  };
in
pkgs.runCommand "proxy-init-regression"
  {
    nativeBuildInputs = [
      pkgs.coreutils
      pkgs.gnugrep
      pkgs.openssl
    ];
  }
  ''
    set -euo pipefail

    fail() { echo "FAIL: $*" >&2; exit 1; }

    state="$TMPDIR/state"
    bundle="$TMPDIR/bundle.pem"
    host_bundle="$TMPDIR/host-bundle.pem"
    printf '%s\n' 'host trust placeholder' > "$host_bundle"

    ${proxyInit}/bin/proxy-init-regression "$state" "$bundle" "$host_bundle" ${echInit}/bin/proxy-ech-init-regression
    grep -F -q -- '--init-ech-state-only --ech-state-dir' "$state/ech-init-args" \
      || fail "ECH state initialization was not ordered through proxy init"

    [[ ! -e "$state/proxy-ca.pem" ]] || fail "obsolete combined CA file was generated"
    [[ -s "$state/proxy-ca-cert.pem" ]] || fail "certificate-only CA file is missing"
    [[ -s "$state/proxy-ca.key" ]] || fail "CA private key is missing"
    [[ ! -e "$state/proxy-ca-dhparam.pem" ]] || fail "unused DH parameters were generated"

    openssl pkey -in "$state/proxy-ca.key" -noout
    openssl x509 -in "$state/proxy-ca-cert.pem" -noout

    if grep -F -q -- 'PRIVATE KEY' "$bundle"; then
      fail "CA bundle contains a private key"
    fi

    grep -F -q -- 'host trust placeholder' "$bundle" || fail "host trust was not preserved"
    grep -F -q -- 'BEGIN CERTIFICATE' "$bundle" || fail "proxy CA was not added to the bundle"

    rm -- "$bundle"
    ${proxyInit}/bin/proxy-init-regression "$state" "$bundle" "$host_bundle" ${echInit}/bin/proxy-ech-init-regression
    openssl pkey -in "$state/proxy-ca.key" -noout
    openssl x509 -in "$state/proxy-ca-cert.pem" -noout

    # Supplied pairs that are invalid or mismatched stop the unit, saying why.
    ca() {
      openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$1" \
        -addext "basicConstraints=critical,CA:$2" -addext "keyUsage=critical,$3" \
        -days 2 -keyout "$TMPDIR/$1.key" -out "$TMPDIR/$1.pem" >/dev/null 2>&1
    }
    ca good true keyCertSign
    ca other true keyCertSign
    ca leaf false keyCertSign
    ca unsigning true digitalSignature
    openssl x509 -in "$TMPDIR/good.pem" -signkey "$TMPDIR/good.key" -copy_extensions copy \
      -not_before 20000101000000Z -not_after 20000102000000Z -out "$TMPDIR/expired.pem"
    openssl pkey -in "$TMPDIR/good.key" -aes256 -passout pass:secret -out "$TMPDIR/locked.key"

    rejects() {
      local credentials="$TMPDIR/credentials-$1-$2"
      mkdir "$credentials"
      cp "$TMPDIR/$1.pem" "$credentials/proxy-ca-cert"
      cp "$TMPDIR/$2.key" "$credentials/proxy-ca-key"
      rm -f "$bundle"
      if CREDENTIALS_DIRECTORY="$credentials" ${proxyInit}/bin/proxy-init-regression \
        "$TMPDIR/state-$1-$2" "$bundle" "$host_bundle" ${echInit}/bin/proxy-ech-init-regression 2> "$TMPDIR/error"; then
        fail "accepted $1 certificate with $2 key"
      fi
      grep -F -q -- "$3" "$TMPDIR/error" || fail "$1/$2: unexpected error: $(cat "$TMPDIR/error")"
      [[ ! -e "$bundle" ]] || fail "$1/$2: published a trust bundle"
    }
    # The expired certificate is signed by the good key.
    cp "$TMPDIR/good.key" "$TMPDIR/expired.key"
    rejects leaf leaf 'is not a CA'
    rejects unsigning unsigning 'may not sign certificates'
    rejects expired expired 'unreadable or expired'
    rejects good other 'does not match'
    rejects good locked 'unreadable or encrypted'

    touch "$out"
  ''
