#!/usr/bin/env bash
# Start an engine the e2e suites can drive, and run them.
#
# The five `e2e_*` suites in sawabona-core talk to a real HTTP engine on
# 127.0.0.1:8888 and refuse to report success without one — tests that
# report nothing on an ordinary `cargo test`. This is the engine they need.
#
#   scripts/e2e-engine.sh start   # build, migrate, serve on :8888
#   scripts/e2e-engine.sh test    # run the five suites against it
#   scripts/e2e-engine.sh stop
#
# Four things the suites require and will not tell you about one at a time:
#
#   * a database whose NAME contains "test" — they TRUNCATE, and the guard
#     refuses anything that does not say it is disposable;
#   * SAWABONA_ENCRYPTION_KEY — absent from the devcontainer, present in CI, so
#     every payment path fails locally with a message that names the variable
#     from inside a panic;
#   * SAWABONA_STRIPE_SECRET_KEY — without it the engine seeds no Stripe
#     configuration, and a webhook signature test then gets 404 (no account at
#     this address) instead of the 401 it asserts;
#   * the SAME admin key and webhook secret on both sides.
set -euo pipefail

cd "$(dirname "$0")/.."

DB_NAME="${E2E_DB_NAME:-sawabona_e2e_test_live}"
PG="${E2E_PG:-postgres://postgres:postgres@localhost:5432}"
export SAWABONA_DATABASE__URL="$PG/$DB_NAME"
export DATABASE_URL="$SAWABONA_DATABASE__URL"
# A throw-away key ("ci-only-test-key-32-bytes-long!!"), the same as CI's.
export SAWABONA_ENCRYPTION_KEY="${SAWABONA_ENCRYPTION_KEY:-Y2ktb25seS10ZXN0LWtleS0zMi1ieXRlcy1sb25nISE=}" # pragma: allowlist secret
export SAWABONA_ADMIN_API_KEY="${SAWABONA_ADMIN_API_KEY:-e2e-admin-key}"
export SAWABONA_STRIPE_SECRET_KEY="${SAWABONA_STRIPE_SECRET_KEY:-sk_test_e2e_not_a_real_key}"
export SAWABONA_STRIPE_WEBHOOK_SECRET="${SAWABONA_STRIPE_WEBHOOK_SECRET:-whsec_e2e_testtesttesttesttest01}"

SUITES=(e2e_adversarial_test e2e_device_lifecycle_test e2e_gpv_proof_test
         e2e_license_admin_test e2e_stripe_payment_test)
LOG=/tmp/sawabona-e2e-engine.log

case "${1:-}" in
  start)
    case "$DB_NAME" in
      *test*) ;;
      *) echo "refusing $DB_NAME: the suites TRUNCATE, so the name must say \"test\"" >&2; exit 1 ;;
    esac
    psql "$PG/postgres" -q -c "SELECT 1 FROM pg_database WHERE datname='$DB_NAME'" \
      | grep -q 1 || psql "$PG/postgres" -q -c "CREATE DATABASE $DB_NAME"
    cargo build --bin sawabona-api
    SAWABONA_SERVER__PORT=8888 SAWABONA_SERVER__HOST=127.0.0.1 \
      ./target/debug/sawabona-api > "$LOG" 2>&1 &
    echo "engine starting (log: $LOG)"
    # It migrates a fresh database first, which takes longer than it looks.
    for _ in $(seq 1 40); do
      if curl -sf http://127.0.0.1:8888/health >/dev/null 2>&1; then
        echo "engine up on :8888"; exit 0
      fi
      sleep 5
    done
    echo "engine did not answer /health; see $LOG" >&2; exit 1
    ;;
  test)
    curl -sf http://127.0.0.1:8888/health >/dev/null 2>&1 \
      || { echo "no engine on :8888 — run '$0 start' first" >&2; exit 1; }
    args=(); for s in "${SUITES[@]}"; do args+=(--test "$s"); done
    # One at a time: they TRUNCATE the tables they share.
    cargo test -p sawabona-core "${args[@]}" --no-fail-fast -- --test-threads=1
    ;;
  stop)
    pkill -f 'target/debug/sawabona-api' && echo "engine stopped" || echo "no engine running"
    ;;
  *)
    sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
