#!/usr/bin/env bash
# Build fresh, disposable fixture values for test_registration_concurrency.sh.
# This script must only be sourced inside the isolated workflow or a disposable local DB.
set -euo pipefail

: "${FT_TEST_DATABASE_URL:?Set FT_TEST_DATABASE_URL to the disposable local Supabase DB URL}"

if [[ ! "$FT_TEST_DATABASE_URL" =~ @(localhost|127\\.0\\.0\\.1|\\[::1\\])(:[0-9]+)?/ ]]; then
  echo "Refusing fixture creation against a non-local database URL." >&2
  return 2 2>/dev/null || exit 2
fi

for bin in openssl sha256sum psql; do
  command -v "$bin" >/dev/null 2>&1 || { echo "Missing required command: $bin" >&2; return 2 2>/dev/null || exit 2; }
done

fixture_dir="$(mktemp -d)"
trap 'rm -rf "$fixture_dir"' RETURN

# The private key exists only in this temporary runner directory and is never committed,
# uploaded as an artifact, or written to GitHub Actions secrets.
openssl genpkey -algorithm ED25519 -out "$fixture_dir/test-ed25519-private.pem"
openssl pkey -in "$fixture_dir/test-ed25519-private.pem" -pubout -out "$fixture_dir/test-ed25519-public.pem"
FT_TEST_KEY_FINGERPRINT="$(
  openssl pkey -pubin -in "$fixture_dir/test-ed25519-public.pem" -outform DER |
    tail -c 32 | sha256sum | awk '{print substr($1,1,16)}'
)"
public_key_pem="$(cat "$fixture_dir/test-ed25519-public.pem")"

export FT_TEST_ORG_ID="f2000000-0000-4000-8000-000000000001"
export FT_TEST_PROJECT_ID="f3000000-0000-4000-8000-000000000001"
export FT_TEST_ACTOR_ID="f1000000-0000-4000-8000-000000000001"
export FT_TEST_KEY_ID="f4000000-0000-4000-8000-000000000001"
export FT_TEST_ARTIFACT_SHA256="$(printf 'FirmwareTrust disposable artifact fixture\n' | sha256sum | awk '{print $1}')"
export FT_TEST_MANIFEST_SHA256="$(printf 'FirmwareTrust disposable manifest fixture\n' | sha256sum | awk '{print $1}')"
export FT_TEST_SIGNATURE_SHA256="$(printf 'FirmwareTrust disposable signature fixture\n' | sha256sum | awk '{print $1}')"

psql "$FT_TEST_DATABASE_URL" -X -v ON_ERROR_STOP=1 \
  -v key_fingerprint="$FT_TEST_KEY_FINGERPRINT" \
  -v public_key_pem="$public_key_pem" \
  -f supabase/tests/fixtures/concurrency_fixture.sql

echo "Created disposable organization/project and an ephemeral Ed25519 public-key fixture."
echo "The matching private key remains in the temporary runner directory and is not needed by the SQL registration harness."
