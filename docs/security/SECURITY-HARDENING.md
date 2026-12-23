# Security Hardening Guide

**Architecture:** Multi-Tenant Rust (Actix-web, SQLx, PostgreSQL)

This document describes the security hardening features implemented in Sawabona and best practices for secure deployment.

## Table of Contents

1. [Rust-Specific Security](#rust-specific-security)
2. [API Server Hardening](#api-server-hardening)
3. [Database Hardening](#database-hardening)
4. [Payment Provider Security](#payment-provider-security)
5. [Cryptographic Security](#cryptographic-security)
6. [Best Practices](#best-practices)
7. [Security Checklist](#security-checklist)

---

## Rust-Specific Security

### Memory Safety

Rust's ownership system provides compile-time memory safety guarantees:

- **No buffer overflows**: Bounds checking on all array access
- **No use-after-free**: Ownership system prevents dangling pointers
- **No data races**: Type system prevents concurrent data mutations
- **No null pointer dereferences**: Option<T> and Result<T, E> types

**Hardening Steps:**

```bash
# Enable all compiler warnings
RUSTFLAGS="-D warnings" cargo build

# Use clippy for additional linting
cargo clippy -- -D warnings

# Check dependencies for known vulnerabilities
cargo audit
```

### Dependency Security

Manage dependencies securely:

```bash
# Audit dependencies for known vulnerabilities
cargo audit

# Update dependencies safely
cargo update

# Check for outdated dependencies
cargo outdated
```

---

## API Server Hardening

### Security headers

The engine adds these headers to every response
(`sawabona-api/src/middleware/security.rs`); they are not configurable:

```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-XSS-Protection: 1; mode=block
Strict-Transport-Security: max-age=31536000; includeSubDomains
```

It sets no `Content-Security-Policy`, `Referrer-Policy` or
`Permissions-Policy`. The engine serves JSON, not pages; add them at your
reverse proxy if your policy requires them.

### HTTPS/TLS Configuration

The engine speaks plain HTTP. Terminate TLS in front of it (reverse proxy,
load balancer or ingress), and send the engine only traffic that came through
it — see `SAWABONA_SECURITY__EDGE_SECRET` in the
[Environment Variables](../reference/ENV-VARS-REFERENCE.md).

```bash
# Generate self-signed certificate (development only)
openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes

# Use Let's Encrypt in production
certbot certonly --standalone -d yourdomain.com
```

### Rate Limiting

One limiter covers every route, keyed by client IP (`X-Forwarded-For` is only
trusted from `security.trusted_proxies`). There is no per-endpoint, per-API-key
or per-licence limit; put one in front of the engine (reverse proxy, WAF) if you
need it.

```bash
SAWABONA_RATE_LIMIT__ENABLED=true
SAWABONA_RATE_LIMIT__REQUESTS_PER_SECOND=100   # per client IP
SAWABONA_RATE_LIMIT__BURST_SIZE=50
SAWABONA_RATE_LIMIT__MAX_TRACKED_KEYS=...      # cap on tracked IP buckets
```

### Authentication

- **Management API**: `Authorization: ApiKey <key>`. The key is matched
  against the keys configured in `SAWABONA_API_KEYS__*` (Argon2id verification
  for a hashed entry, a constant-time comparison for a plaintext one); its role
  (read-only, write, admin) and its tenant or product scope come from that
  configuration.
- **Licence tokens**: `Authorization: Bearer <token>`, the JWT that
  `/api/v1/licenses/validate` returns, signed HS256 with `SAWABONA_JWT__SECRET`.
  It reaches only the licence's own usage and device routes.
- **Signed entitlements**: Ed25519, verifiable by a client with the public key
  alone — see [Entitlement signing](ENTITLEMENT-SIGNING-ED25519.md).
- **Payment webhooks**: verified with each provider's own signature scheme
  (Mollie, which signs nothing, by reading the payment back from its API)
  before anything is processed.

Optional second factors — TOTP and an IP allowlist — are switched on in the
`security` section of the configuration.

---

## Database Hardening

### PostgreSQL Configuration

Harden PostgreSQL for production (`postgresql.conf`):

```ini
# Enable SSL
ssl = on

# Restrict connections
max_connections = 100

# Enable logging
log_connections = on
log_disconnections = on
log_statement = 'ddl'

# Set password encryption
password_encryption = scram-sha-256
```

Do not set `log_statement = 'all'` in production: it writes every statement's
parameters to the server log, and those include licence keys being looked up
and secrets being stored.

### Query safety

Every query the engine runs is parameterised (`$1`, `$2`, … bound with SQLx);
no SQL is assembled from request input. They are plain SQLx queries, not the
compile-time-checked `query!` macros.

### Connection Security

Configure secure database connections:

```bash
# Use SSL for database connections
SAWABONA_DATABASE__URL=postgresql://user:password@host/db?sslmode=require

# Connection pool
SAWABONA_DATABASE__MAX_CONNECTIONS=10
SAWABONA_DATABASE__CONNECTION_TIMEOUT=30
```

### Backup Security

Implement secure backups:

```bash
# Encrypted backups
pg_dump -Fc sawabona | gpg --encrypt > backup.sql.gpg

# Automated backups with retention
0 2 * * * pg_dump -Fc sawabona | gpg --encrypt > /backups/sawabona-$(date +\%Y\%m\%d).sql.gpg
```

Keep `SAWABONA_ENCRYPTION_KEY` out of the backups: a dump holds the
ciphertexts, and only the key opens them.

---

## Payment Provider Security

### API Key Management

The engine encrypts every payment-provider credential with AES-256-GCM before
storing it; you never call the encryption yourself. Credentials reach it either
through the Admin API (`PUT /api/v1/admin/payments/providers/{provider}`) or,
the first time only, from the environment — see
[Secrets Management](SECRETS-MANAGEMENT-GUIDE.md) and
[Encryption at Rest](ENCRYPTION-AT-REST.md). A plaintext credential is never
logged.

### Environment Variables

Payment-provider credentials can seed the stored configuration from the
environment:

```bash
# .env (development only, never commit)
SAWABONA_STRIPE_SECRET_KEY=sk_test_abc123xyz789
SAWABONA_STRIPE_WEBHOOK_SECRET=whsec_...
SAWABONA_FLUTTERWAVE_SECRET_KEY=your-flutterwave-key

# Production: have your secret manager provide them as variables, or as files
# named by SAWABONA_<NAME>_FILE
```

### Webhook Verification

Every incoming payment webhook is verified with the provider's own scheme (for
example Stripe's timestamped HMAC-SHA256 signature) using the webhook secret
stored for that provider. Mollie signs nothing: its webhook carries only a
payment id, and the engine acts on the payment it reads back from Mollie's API
with the stored key. A webhook that fails verification is refused and changes
nothing.

### Provider Health Checks

Monitor payment provider connectivity:

```bash
# Check provider health
curl -X POST -H "Authorization: ApiKey <admin-key>" \
  https://<engine>/api/v1/admin/payments/providers/stripe/test
```

The engine calls the provider with the stored credentials and answers whether
they work. There is no CLI command for it.

### Webhook Event Deduplication

The engine records the provider's event and transaction identifiers, so a
webhook delivered twice — or replayed — is applied once.

---

## Cryptographic Security

### Geometric Proof System

Licence validation is a challenge-response: the client proves it holds the
licence key by returning an HMAC-SHA256 proof keyed to it, and the server
recomputes it and compares in constant time. The protocol, and how a verifier
rebuilds it, is in [Geometric Proof](GEOMETRIC-PROOF.md); the implementation is
the `sawabona-proof` kernel, and the request handling is
`sawabona-api/src/handlers/geometric_proof.rs` and
`sawabona-api/src/handlers/licenses.rs`.

### JWT Signing

Licence tokens are signed with HS256 (`jsonwebtoken`, `SAWABONA_JWT__SECRET`).
Only the engine, and a gateway you give the secret to, can verify them; a
client verifies the Ed25519-signed entitlement instead.

### HMAC-SHA256

HMAC-SHA256 keys the geometric proofs and the signatures on outgoing webhooks
the engine sends to your endpoints.

---

## Best Practices

### General Security

1. **Use HTTPS**: Always use TLS/SSL in production (enforce with HSTS)
2. **Secrets**: Provide secrets as environment variables or `_FILE` files from a secret manager
3. **Regular Updates**: Keep Rust dependencies up to date and run `cargo audit`
4. **Monitoring**: Implement security monitoring and alerting
5. **Audit Logs**: Review the licence audit records regularly
6. **Least Privilege**: Run services with minimal required permissions

### API Server Security

1. **Rate Limiting**: Tune the global per-IP limit; add per-endpoint limits at the proxy if needed
2. **CORS**: Use restrictive CORS policies
3. **Security Headers**: Add the headers the engine does not set (CSP, Referrer-Policy) at the proxy if you need them
4. **Request Validation**: Validate all inputs using Serde and Actix-web extractors
5. **Error Handling**: Don't expose sensitive information in error messages

### License Security

1. **Key Rotation**: Rotate API keys periodically
2. **Least Privilege**: Grant minimum necessary permissions (read-only and product-scoped keys)
3. **Expiration**: Set expiration dates on licenses
4. **Validation**: Always validate licenses server-side
5. **Signed entitlements**: Configure a signing key and pin its public key in your application

### Payment Provider Security

1. **Webhook Verification**: Configure each provider's webhook secret
2. **Provider Health**: Monitor payment provider connectivity
3. **Credential rotation**: Rotate at the provider, then update the stored copy through the Admin API

### Database Security

1. **Encryption**: Keep the encryption key away from the database and its backups
2. **Backups**: Regular encrypted backups with secure storage
3. **Access Control**: Restrict database access with least privilege
4. **Connection Security**: Use SSL/TLS for database connections
5. **Migrations**: Run `sawabona db migrate` with the schema owner; run the engine with a role that cannot alter the schema

---

## Security Checklist

### Pre-Production

**Rust & Dependencies**

- [ ] Run `cargo audit` and fix all vulnerabilities
- [ ] Run `cargo clippy -- -D warnings` and fix all warnings
- [ ] Enable all compiler warnings with `RUSTFLAGS="-D warnings"`
- [ ] Review all `unsafe` code blocks
- [ ] Update all dependencies to latest versions

**API Server**

- [ ] Enable HTTPS with valid SSL certificate
- [ ] Check the security headers reach clients (the engine sends HSTS, X-Content-Type-Options, X-Frame-Options; add CSP and the rest at the proxy if needed)
- [ ] Set up rate limiting (100 req/sec default)
- [ ] Configure CORS policies (restrictive)
- [ ] Enable request logging and monitoring
- [ ] Test all error handling paths

**Database**

- [ ] Enable PostgreSQL SSL/TLS
- [ ] Configure PostgreSQL logging
- [ ] Set up automated encrypted backups
- [ ] Test backup and recovery procedures
- [ ] Verify least privilege database user

**Payment Providers**

- [ ] List in `SAWABONA_PAYMENT_PROVIDERS` exactly the providers you sell through
- [ ] Verify webhook signatures work correctly
- [ ] Test webhook event deduplication
- [ ] Set `SAWABONA_ENCRYPTION_KEY` before storing any credential
- [ ] Provide secrets through environment variables or `_FILE` files

**Monitoring & Logging**

- [ ] Set up security monitoring and alerting
- [ ] Review the licence audit records
- [ ] Configure log retention policies
- [ ] Test log aggregation and analysis

**Documentation**

- [ ] Review security documentation
- [ ] Document all security configurations
- [ ] Create incident response procedures
- [ ] Perform security audit

### Production

**Ongoing Monitoring**

- [ ] Monitor security alerts daily
- [ ] Review audit logs weekly
- [ ] Monitor payment provider health
- [ ] Monitor webhook delivery status
- [ ] Check for unusual access patterns

**Maintenance**

- [ ] Run `cargo audit` monthly
- [ ] Update dependencies monthly
- [ ] Rotate API keys quarterly
- [ ] Review security configurations quarterly
- [ ] Perform penetration testing annually

**Incident Response**

- [ ] Have incident response plan in place
- [ ] Test incident response procedures
- [ ] Document all security incidents
- [ ] Perform post-incident reviews

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE Top 25](https://cwe.mitre.org/top25/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [Rust Security Guidelines](https://anssi-fr.github.io/rust-guide/)
- [Actix-web Security](https://actix.rs/docs/security/)
- [SQLx Documentation](https://github.com/launchbadge/sqlx)
