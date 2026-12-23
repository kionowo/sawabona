# Self-Hosted Deployment Examples

## Files

- **docker-compose.yml** - PostgreSQL, Redis, a one-shot migration, the restricted database role, the Sawabona API (one copy or several) and Caddy
- **make-secrets.sh** - writes `secrets/`, the files the containers read their secrets from
- **Caddyfile** - the only way in: TLS with an automatically obtained and renewed certificate, the `X-Edge-Auth` / `CF-Connecting-IP` headers the API requires, and requests spread over every copy of the API
- **sawabona.service** - systemd unit for a deployment without containers

For a cluster, see [`deploy/kubernetes/`](../../deploy/kubernetes/README.md).

## Docker Compose

What it enforces:

- **Two database roles.** The API runs as `sawabona_app`, which reads and
  writes rows but owns nothing (`scripts/sql/01_app_role.sql`); migrations
  run separately, as the schema owner.
- **Two networks.** `data` is internal, with no way out: PostgreSQL, Redis,
  the migration and the API. `edge` holds Caddy and the API. Caddy cannot
  reach the database, and the database cannot reach the internet.
- **Secrets are files**, never environment variables: each is mounted into
  the containers that use it and no other, so it does not show in
  `docker inspect` and is not inherited by child processes. The engine reads
  `SAWABONA_<NAME>_FILE` as the file holding `SAWABONA_<NAME>`.
- **Every container locked down:** non-root user, read-only filesystem, no
  Linux capability, no privilege escalation, a process limit. Images pinned
  by digest.
- **One way in.** Only Caddy publishes ports; it redirects HTTP to HTTPS and
  offers TLS 1.2 and 1.3 only.

Point `SAWABONA_DOMAIN` at this host (ports 80 and 443 reachable) and Caddy
obtains the certificate itself:

```bash
./make-secrets.sh                       # once: secrets/, readable by you only
export SAWABONA_DOMAIN=license.example.com

docker compose up -d --build
curl https://$SAWABONA_DOMAIN/health

docker compose logs -f sawabona-api
docker compose down
```

`make-secrets.sh` draws each password once and writes the URLs that carry it
from that value, so a URL and the server it opens cannot disagree. It refuses
to run over an existing `secrets/`: new passwords would lock the engine out of
the database it already has. The admin API key is in `secrets/admin-api-key`.

The image is built with every payment provider, but only those listed in
`SAWABONA_PAYMENT_PROVIDERS` are registered (default `stripe`). To use another,
add it to the `sawabona-api` service's `environment`, e.g.
`SAWABONA_PAYMENT_PROVIDERS: stripe,paddle`, then configure it through
`PUT /api/v1/admin/payments/providers/{provider}`.

Start order: `postgres` and `redis`, `migrate` (`sawabona db migrate`),
`app-role`, `sawabona-api`, `caddy`; `migrate` and `app-role` run again on
every `up` and change nothing the second time. `SAWABONA_DOMAIN=localhost`
gives a local, self-signed certificate for a trial.

### Several copies of the API

```bash
docker compose up -d --scale sawabona-api=3
```

The copies share their rate limit and their pending geometric-proof
challenges through Redis: a challenge issued by one copy is answered by any
other, and three copies allow the configured rate, not three times it. Caddy
finds every copy under the name `sawabona-api` within five seconds and skips
one that is restarting. If Redis stops, each copy enforces the limit on its
own until it answers again. Scale back with `--scale sawabona-api=1`.

## Without containers (systemd)

Needs PostgreSQL with a database `sawabona` owned by a role `sawabona`, and a
TLS proxy in front of `127.0.0.1:8000` that **sets** (never passes through)
`X-Edge-Auth` and `CF-Connecting-IP`, as the `Caddyfile` does; with Caddy on
the same host, replace the `dynamic a sawabona-api 8000` block with
`to 127.0.0.1:8000`. One copy needs no Redis; for several, set
`SAWABONA_REDIS__URL` on each to the same Redis.

```bash
# 1. Build the server and the CLI
cargo build --release -p sawabona-api --bin sawabona-api --features all-providers
cargo build --release -p sawabona-cli --bin sawabona
sudo cp target/release/sawabona-api target/release/sawabona /usr/local/bin/

# 2. Schema, as its owner, then the restricted role
SAWABONA_DATABASE__URL=postgresql://sawabona:<owner-password>@localhost:5432/sawabona \
SAWABONA_DATABASE__AUTO_MIGRATE=false SAWABONA_SERVER__ENVIRONMENT=production \
SAWABONA_ENCRYPTION_KEY=... SAWABONA_ADMIN_API_KEY=... \
SAWABONA_JWT__SECRET=... SAWABONA_SECURITY__EDGE_SECRET=... \
  sawabona db migrate
psql -h localhost -U sawabona -d sawabona \
  -v app_password="'<app-password>'" -f scripts/sql/01_app_role.sql

# 3. The service account and its environment file
sudo useradd -r -s /bin/false sawabona
sudo mkdir -p /opt/sawabona
sudo tee /opt/sawabona/.env > /dev/null <<'EOF'
SAWABONA_DATABASE__URL=postgresql://sawabona_app:<app-password>@localhost:5432/sawabona
SAWABONA_DATABASE__AUTO_MIGRATE=false
SAWABONA_ENCRYPTION_KEY=<openssl rand -base64 32>
SAWABONA_ADMIN_API_KEY=<openssl rand -hex 32>
SAWABONA_JWT__SECRET=<openssl rand -hex 48>
SAWABONA_SECURITY__EDGE_SECRET=<openssl rand -hex 32>
SAWABONA_PAYMENT_PROVIDERS=stripe
SAWABONA_PUBLIC_URL=https://license.example.com
EOF
sudo chown -R sawabona:sawabona /opt/sawabona
sudo chmod 600 /opt/sawabona/.env

# 4. The service
sudo cp examples/self-hosted-deployment/sawabona.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sawabona
curl http://127.0.0.1:8000/health
sudo journalctl -u sawabona -f
```

After an upgrade, run step 2 again before `sudo systemctl restart sawabona`.

## Backup

```bash
docker compose exec postgres pg_dump -U sawabona sawabona > backup.sql
docker compose exec -T postgres psql -U sawabona sawabona < backup.sql
```

See [DEPLOYMENT-GUIDE.md](../../docs/guides/DEPLOYMENT-GUIDE.md) for troubleshooting.
