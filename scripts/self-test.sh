#!/bin/bash
# End-to-end test with a throwaway key and self-signed certificate (the "local-key" provider).
# Proves the token extension builds, loads and lets codesign sign, without needing any KMS.
# Usage: scripts/self-test.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
export RUNNER_TEMP="$WORK"
export GITHUB_OUTPUT="$WORK/output" GITHUB_STATE="$WORK/state"
: > "$GITHUB_OUTPUT"; : > "$GITHUB_STATE"

cleanup() {
  # Hand the saved state to the post step the way the runner would.
  while IFS= read -r line; do
    case "$line" in *"<<"*) name="${line%%<<*}"; IFS= read -r value; export "STATE_${name}=${value}";; esac
  done < "$GITHUB_STATE"
  node "$ROOT/src/post.js" || true
  rm -rf "$WORK"
}
trap cleanup EXIT

openssl genrsa -out "$WORK/key.pem" 2048 2>/dev/null
cat > "$WORK/cert.cnf" <<CNF
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = kms-codesign self-test
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
CNF
openssl req -new -x509 -key "$WORK/key.pem" -sha256 -days 2 -config "$WORK/cert.cnf" -out "$WORK/cert.pem"

# Input names contain hyphens, which the shell cannot assign directly; `env` can.
env "INPUT_PROVIDER=local-key" "INPUT_CERTIFICATE-FILE=$WORK/cert.pem" "INPUT_LOCAL-KEY-FILE=$WORK/key.pem" \
  node "$ROOT/src/main.js"
[ "${PIPESTATUS[0]}" -eq 0 ]

IDENTITY="$(awk 'f{print;exit} /^identity<</{f=1}' "$GITHUB_OUTPUT")"
[ -n "$IDENTITY" ] || { echo "no identity output"; exit 1; }

printf 'int main(void){return 0;}\n' > "$WORK/hello.c"
cc "$WORK/hello.c" -o "$WORK/hello"
codesign --force --sign "$IDENTITY" --options runtime --timestamp=none "$WORK/hello"
codesign --verify --strict -R="certificate leaf = H\"$IDENTITY\"" "$WORK/hello"
codesign -dvv "$WORK/hello" 2>&1 | grep -E "^Authority|flags"
echo "self-test passed"
