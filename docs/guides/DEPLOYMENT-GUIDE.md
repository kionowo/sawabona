# Sawabona Deployment Guide

This guide covers deploying Sawabona as a self-hosted licensing server.

## Pre-Deployment Checklist

- [ ] Rust 1.100 installed (pinned in `rust-toolchain.toml`; `rustup` picks it up automatically)
- [ ] PostgreSQL 15 or 16 (the versions CI runs; 13 is the minimum) installed and running
- [ ] Payment provider accounts created (Stripe recommended)
- [ ] A domain pointing at the host (the proxy obtains the TLS certificate)
- [ ] Environment variables configured
- [ ] Database backups configured
- [ ] Monitoring and logging set up
- [ ] Firewall rules configured

---

## Deployment Options

### 1. Docker Compose

The root `docker-compose.yml` is the devcontainer, not a deployment. The
self-hosted stack is `examples/self-hosted-deployment/`; its `README.md` has
the commands. What it enforces:

- **Two database roles.** `migrate` runs `sawabona db migrate` as the schema
  owner, `app-role` creates `sawabona_app` (`scripts/sql/01_app_role.sql`: no
  superuser, owns no table, cannot rewrite the audit log), and the API runs as
  `sawabona_app` with startup migrations off.
- **Secrets are files** (`make-secrets.sh` writes them), each mounted only into
  the containers that use it, never an environment variable.
- **One copy of the API or several** (`docker compose up -d --scale
  sawabona-api=3`): they share their rate limit and pending challenges through
  Redis, and Caddy spreads requests over all of them.
- **Two networks.** `data` is internal (PostgreSQL, Redis, migration, API) and
  has no way out; `edge` holds Caddy and the API. Caddy cannot reach the database.
- **Locked-down containers:** non-root, read-only filesystem, no Linux
  capability, no privilege escalation, a process limit, images pinned by digest.
- **One way in: Caddy.** It obtains and renews the certificate (ACME),
  redirects HTTP to HTTPS, serves TLS 1.2/1.3 only, and sets two headers on
  every request, overwriting whatever the client sent: `X-Edge-Auth` (without
  it the API answers 403) and `CF-Connecting-IP` (the address the rate limiter
  counts).

Payment providers are configured afterwards through the admin API
(`PUT /api/v1/admin/payments/providers/{provider}`). The image is built with all
four, but only those listed in `SAWABONA_PAYMENT_PROVIDERS` are registered
(default `stripe`): add it to the `sawabona-api` environment to use another.

### 2. Bare Metal Deployment

Use the unit shipped in `examples/self-hosted-deployment/sawabona.service` and
the steps in that directory's `README.md`: build the server and the CLI,
migrate as the schema owner, create the restricted role, write
`/opt/sawabona/.env`, install the unit.

The unit sets `SAWABONA_SERVER__ENVIRONMENT=production` itself. Without it the
binary starts in **development**, with every production guard off, whatever
secrets it is given — outside the Docker image nothing else sets it.

### 3. Kubernetes Deployment

`deploy/kubernetes/` and its `README.md`: the same two database roles, a setup
Job that migrates before the API starts, the restricted Pod Security Standard
on the namespace, network policies that deny everything but edge → API →
PostgreSQL and Redis, every secret mounted as a file, and Caddy as the edge.
**Two API replicas**, and any number works: they share their rate limit and
pending challenges through Redis.

### One copy or several

One copy needs no Redis. Several need one setting, `SAWABONA_REDIS__URL`, the
same on every copy (as a file: `SAWABONA_REDIS__URL_FILE`):

| | One copy | Several, with `SAWABONA_REDIS__URL` |
|---|---|---|
| Rate limit | counted in memory | counted in Redis: one budget per client for all copies |
| Pending proof challenges | in memory | in Redis: issued by one copy, answered on any |
| Redis stops | — | each copy enforces the limit on its own until it is back |
| Background jobs (webhook delivery, the device-lease reaper, retention purges) | — | already safe on every copy: webhook deliveries are claimed in PostgreSQL (`FOR UPDATE SKIP LOCKED`, with a lease), a seat is released once however many reapers race for it, and a purge deletes what is already gone harmlessly |

---

## Environment Configuration

What a production server needs. It refuses to start without the JWT secret,
the edge secret or its public URL, or with migrations on boot. The encryption key and the
admin key are not checked at start-up, but without the first no provider
credential can be stored or read, and without the second no admin route
answers:

```bash
SAWABONA_SERVER__ENVIRONMENT=production
SAWABONA_DATABASE__URL=postgresql://sawabona_app:<password>@<host>:5432/sawabona
SAWABONA_DATABASE__AUTO_MIGRATE=false        # migrate separately, as the schema owner
SAWABONA_ENCRYPTION_KEY=<openssl rand -base64 32>
SAWABONA_ADMIN_API_KEY=<openssl rand -hex 32>
SAWABONA_JWT__SECRET=<openssl rand -hex 48>  # at least 32 bytes
SAWABONA_SECURITY__EDGE_SECRET=<openssl rand -hex 32>  # at least 32 bytes
SAWABONA_PUBLIC_URL=https://license.example.com  # registered as the webhook intake on vendors' payment accounts
```

Each of these can be given as a file instead, and secrets should be:
`SAWABONA_ENCRYPTION_KEY_FILE=/run/secrets/encryption-key` reads the key from
that file. Setting both forms, or naming a file that cannot be read, refuses
to start. See [Secrets from files](../reference/ENV-VARS-REFERENCE.md#secrets-from-files-_file).

Payment providers are registered with `SAWABONA_PAYMENT_PROVIDERS` (default
`stripe`; each must be compiled in) and configured through
`PUT /api/v1/admin/payments/providers/{provider}` once the server runs. Every
other setting, with its default, is in
[Environment Variables](../reference/ENV-VARS-REFERENCE.md).

---

## Database Setup

```bash
# Create database
createdb sawabona

# Run migrations
cargo run -p sawabona-cli -- db migrate

# Seed initial data
# The catalogue is yours and is not shipped: copy the example, describe your
# own products, and point the seed at it. Set SAWABONA_TENANCY__OWNER_TENANT
# first, or the seed asks before putting the catalogue in the anonymous
# default bucket.
# Nothing ships at config/catalog.toml; it is the path `db seed` reads when
# --catalog is omitted, so the copy below creates it. TOML, JSON or YAML.
cp examples/catalog.example.toml config/catalog.toml
cargo run -p sawabona-cli -- db seed --catalog config/catalog.toml

# Set SAWABONA_CATALOG_PATH and the file rewrites itself whenever a CLI command
# changes a product or a plan. `db status` reports it as stale when something
# changed through the API instead. Regenerate at any time:
cargo run -p sawabona-cli -- db export-catalog
```

---

## SSL/TLS Configuration

### The proxy in front of the API

Start from `examples/self-hosted-deployment/Caddyfile`. Whatever proxy is
used, it must **set** (not pass through) two headers on every request:

- `X-Edge-Auth: <SAWABONA_SECURITY__EDGE_SECRET>` — without it every route but
  `/health` answers 403.
- `CF-Connecting-IP: <client address>` — the address the rate limiter and the
  audit trail use. A proxy that does not overwrite it lets a client choose its
  own address.

For a server outside Docker, replace the `dynamic a sawabona-api 8000 { … }`
block with `to 127.0.0.1:8000`.

---

## Monitoring & Logging

### Health Check

```bash
curl https://license.yourcompany.com/health
```

### Logs

The server writes no log file: it logs to standard output.

```bash
# Docker
docker compose logs -f sawabona-api   # from examples/self-hosted-deployment/

# Systemd
journalctl -u sawabona -f

# Kubernetes
kubectl -n sawabona logs -f deployment/sawabona-api
```

---

## Backup Strategy

### Database Backups

```bash
# Daily backup
0 2 * * * pg_dump sawabona > /backups/sawabona_$(date +\%Y\%m\%d).sql

# Restore
psql sawabona < /backups/sawabona_20260128.sql
```

---

## Performance Tuning

### PostgreSQL

```sql
-- Increase connection pool
ALTER SYSTEM SET max_connections = 200;

-- Enable query optimization
ALTER SYSTEM SET shared_buffers = '256MB';
ALTER SYSTEM SET effective_cache_size = '1GB';
```

### Sawabona

```bash
# Database connection pool size (database.max_connections)
export SAWABONA_DATABASE__MAX_CONNECTIONS=20

# Requests per second per client IP, shared by every worker, and by every copy
# when SAWABONA_REDIS__URL is set (default 100)
export SAWABONA_RATE_LIMIT__REQUESTS_PER_SECOND=200
```

---

## Troubleshooting

### Port Already in Use

```bash
lsof -i :8000
kill -9 <PID>
```

### Database Connection Failed

```bash
# Test connection
psql -U user -d sawabona -c "SELECT 1"

# The URL the server reads
echo $SAWABONA_DATABASE__URL
```

### Payment Provider Not Working

```bash
# Check provider health
curl -X POST https://license.yourcompany.com/api/v1/admin/payments/providers/stripe/test \
  -H "Authorization: ApiKey <admin-key>"
```

---

**Need Help?**

- **Documentation:** https://docs.sawabona.dev
- **GitHub Issues:** https://github.com/kionowo/sawabona/issues
