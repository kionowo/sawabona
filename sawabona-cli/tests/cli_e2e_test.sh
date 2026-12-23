#!/usr/bin/env bash
# E2E test for sawabona CLI against a real database.
#
# Prerequisites:
#   - PostgreSQL available at SAWABONA_DATABASE__URL
#   - sawabona binary built (cargo build -p sawabona-cli)
#
# Usage:
#   ./tests/cli_e2e_test.sh

set -euo pipefail

# ── Configuration ──────────────────────────────────────────────
export SAWABONA_DATABASE__URL="${SAWABONA_DATABASE__URL:-postgres://postgres:postgres@db:5432/sawabona_cli_e2e_test}"
export SAWABONA_ENCRYPTION_KEY="${SAWABONA_ENCRYPTION_KEY:-Y2ktb25seS10ZXN0LWtleS0zMi1ieXRlcy1sb25nISE=}" # pragma: allowlist secret
export SAWABONA_ADMIN_API_KEY="${SAWABONA_ADMIN_API_KEY:-test-admin-key-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx}"
export RUST_LOG=error  # suppress info/debug noise

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI="${REPO_ROOT}/../target/debug/sawabona"

PASS=0
FAIL=0
TOTAL=0

pass() { PASS=$((PASS + 1)); TOTAL=$((TOTAL + 1)); echo "  ✓ $1"; }
fail() { FAIL=$((FAIL + 1)); TOTAL=$((TOTAL + 1)); echo "  ✗ $1"; }

assert_exit_0() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then pass "$desc"; else fail "$desc (exit $?)"; fi
}

assert_output_contains() {
    local desc="$1"; local needle="$2"; shift 2
    local output
    output=$("$@" 2>&1) || true
    if echo "$output" | grep -q "$needle"; then pass "$desc"; else fail "$desc — expected '$needle' in output"; fi
}

assert_exit_nonzero() {
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then fail "$desc (expected failure but got 0)"; else pass "$desc"; fi
}

# ── Setup: create isolated test DB ───────────────────────────
echo "Setting up test database..."
PGPASSWORD=postgres psql -h db -U postgres -c "DROP DATABASE IF EXISTS sawabona_cli_e2e_test;" >/dev/null 2>&1
PGPASSWORD=postgres psql -h db -U postgres -c "CREATE DATABASE sawabona_cli_e2e_test;" >/dev/null 2>&1

cleanup() {
    echo ""
    echo "Cleaning up test database..."
    PGPASSWORD=postgres psql -h db -U postgres -c "DROP DATABASE IF EXISTS sawabona_cli_e2e_test;" >/dev/null 2>&1
}
trap cleanup EXIT

# ── Tests ──────────────────────────────────────────────────────
echo ""
echo "=== CLI E2E Tests ==="
echo ""

# 1. Version (no DB needed)
echo "── version ──"
assert_output_contains "version shows version number" "0.1.0" "$CLI" version

# 2. DB init (runs migrations)
echo "── db init ──"
assert_exit_0 "db init succeeds" "$CLI" db init

# 3. DB status (shows table counts)
echo "── db status ──"
assert_output_contains "db status shows Products count" "Products:" "$CLI" db status
assert_output_contains "db status shows zero licenses" "Licenses: " "$CLI" db status

# 4. DB seed (creates products, plans, licenses)
echo "── db seed ──"
assert_exit_0 "db seed succeeds" "$CLI" db seed --yes --catalog "$REPO_ROOT/../examples/catalog.example.toml"
# Verify seed created data
assert_output_contains "db status shows the seeded products" "Products: 2" "$CLI" db status

# 5. DB seed is idempotent
echo "── db seed (idempotent) ──"
assert_exit_0 "db seed second run succeeds" "$CLI" db seed --yes --catalog "$REPO_ROOT/../examples/catalog.example.toml"

# 6. Health check
echo "── health check ──"
assert_output_contains "health check runs" "Database" "$CLI" health check

# 7. Config show
echo "── config show ──"
assert_output_contains "config show displays server" "Server" "$CLI" config show

# 8. Invalid subcommand
echo "── error handling ──"
assert_exit_nonzero "invalid subcommand fails" "$CLI" nonexistent

# ── Summary ────────────────────────────────────────────────────
echo ""
echo "=== Results: $PASS/$TOTAL passed, $FAIL failed ==="
if [ "$FAIL" -gt 0 ]; then exit 1; fi
