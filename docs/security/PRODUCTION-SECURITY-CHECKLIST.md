# Production Security Checklist

Complete this checklist before deploying SAWABONA to production.

## Pre-Deployment Checklist

### Secrets & Configuration

- [ ] All secrets rotated from defaults
- [ ] JWT secret of at least 32 characters (64 recommended); shorter is refused outside development
- [ ] Admin API key >= 32 characters
- [ ] Every API key variable holds the key's Argon2id hash (`sawabona key hash`), not the key; then `SAWABONA_API_KEYS__REQUIRE_HASHED=true` (see [Secrets Management](SECRETS-MANAGEMENT-GUIDE.md#api-keys-are-stored-as-hashes))
- [ ] `SAWABONA_ENCRYPTION_KEY` generated and configured
- [ ] Payment provider keys configured (if enabled)
- [ ] Database credentials set (not default)
- [ ] Secrets delivered by a secret manager, as variables or `_FILE` files
- [ ] No hardcoded secrets in code or config files

### Environment Settings

Nested fields take a **double** underscore. A single one is discarded in
silence. `SAWABONA_ENVIRONMENT` and `SAWABONA_SERVER_ENVIRONMENT` set nothing
on the engine: set to a value other than `SAWABONA_SERVER__ENVIRONMENT`'s they
stop the server, set to the same value they are only logged (the client SDKs
read `SAWABONA_ENVIRONMENT` for their own purpose).

- [ ] `SAWABONA_SERVER__ENVIRONMENT=production` — the one name that decides
      whether the JWT-secret guard, the edge-secret guard and the refusal to
      migrate on boot are in force
- [ ] `SAWABONA_LOGGING__LEVEL=info` (not debug)
- [ ] `SAWABONA_DATABASE__AUTO_MIGRATE=false`, with `sawabona db migrate` run
      separately by the schema owner
- [ ] `SAWABONA_PAYMENT_PROVIDERS` lists exactly the providers this deployment
      sells through

`SAWABONA_DEBUG`, `SAWABONA_SECURITY_HSTS_ENABLED` and `SAWABONA_WORKERS`
correspond to no setting and do nothing. HSTS is applied by the security
middleware and is not configurable.

### Database Security

- [ ] PostgreSQL configured and accessible
- [ ] Database volume encrypted at the storage or platform level
- [ ] SSL/TLS connection configured
- [ ] Database backups configured and tested
- [ ] Backup encryption enabled
- [ ] Database credentials in secrets manager

### Cryptographic Security

- [ ] Encryption key stored in a secret manager, never next to the database or its backups
- [ ] Key rotation procedure written down ([Encryption at Rest](ENCRYPTION-AT-REST.md#rotating-the-key))
- [ ] Ed25519 catalogue signing key (`SAWABONA_CATALOG__SIGNING_KEY_B64`) generated and configured
- [ ] `SAWABONA_CATALOG__REQUIRE_SIGNING=true` once the key is set
- [ ] Encryption key backup procedures documented

### Network & Access Control

- [ ] CORS origins restricted (no wildcards)
- [ ] `SAWABONA_SECURITY__TRUSTED_PROXIES` names every proxy, other than the CDN, that sets `X-Forwarded-For`
- [ ] Rate limiting enabled
- [ ] Rate limits appropriate for endpoints
- [ ] Firewall rules configured
- [ ] VPN/Bastion host for admin access

### Security Headers

The engine always sends HSTS, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff` and `X-XSS-Protection`. Anything else is your
proxy's:

- [ ] CSP header configured at the proxy (if your policy requires it)
- [ ] Referrer-Policy configured at the proxy (if needed)
- [ ] Permissions-Policy configured at the proxy (if needed)

## Security Scanning

### Code Security

- [ ] `cargo audit` passed (no known-vulnerable dependency)
- [ ] `cargo clippy -- -D warnings` passed

### Dependency Security

- [ ] All dependencies up-to-date
- [ ] No deprecated packages
- [ ] License compliance verified

### Container Security

- [ ] Trivy scan passed (Docker image)
- [ ] No HIGH/CRITICAL vulnerabilities
- [ ] Multi-stage build used
- [ ] Non-root user in container
- [ ] Read-only filesystem where possible

### Secret Scanning

- [ ] A secret scanner run over the deployment's configuration and its history
- [ ] No secrets in git history
- [ ] Push protection enabled

## Testing

### Functional Testing

- [ ] All unit tests passed
- [ ] All integration tests passed
- [ ] All E2E tests passed
- [ ] Smoke tests passed
- [ ] Performance tests passed

### Security Testing

- [ ] Authentication tests passed
- [ ] Authorization tests passed
- [ ] Input validation tests passed
- [ ] Rate limiting tests passed
- [ ] Encryption tests passed
- [ ] Audit logging tests passed

## Documentation

### Security Documentation

- [ ] [Threat Model](THREAT-MODEL.md) reviewed
- [ ] An incident procedure exists for this deployment, and names who is on
      call and how a compromised signing key is rotated
- [ ] A rollback procedure exists and has been tested

### Operational Documentation

- [ ] Deployment runbooks updated
- [ ] Incident response procedures documented
- [ ] Backup/restore procedures documented
- [ ] Monitoring and alerting documented
- [ ] Escalation procedures documented

## Monitoring & Alerting

### Logging

- [ ] Audit logging enabled
- [ ] Security events logged
- [ ] Log aggregation configured
- [ ] Log retention policy set
- [ ] Logs encrypted at rest
- [ ] Logs never record secrets (no `log_statement = 'all'` on PostgreSQL)

### Monitoring

- [ ] Security monitoring configured
- [ ] Rate limit monitoring enabled
- [ ] Failed authentication monitoring (from the engine's logs; it keeps no per-source count)
- [ ] Unauthorized access monitoring
- [ ] Decryption failures in the engine's logs alerted on

### Alerting

- [ ] Alert channels configured (email, Slack, PagerDuty)
- [ ] Critical alerts configured
- [ ] On-call rotation established
- [ ] Alert response procedures documented
- [ ] Alert testing completed

## Post-Deployment Verification

### Health Checks

- [ ] Health endpoint responding
- [ ] All services healthy
- [ ] Database connectivity verified
- [ ] Redis connectivity verified (when `SAWABONA_REDIS__URL` is set — required to run more than one copy of the engine)
- [ ] External services accessible

### Security Verification

- [ ] HSTS header present
- [ ] CSP header present, if your proxy sets one
- [ ] Security headers validated
- [ ] Rate limiting enforced
- [ ] Authentication working
- [ ] License validation working
- [ ] Payment webhooks accessible

### Functional Verification

- [ ] API endpoints responding
- [ ] License validation working
- [ ] Payment processing working
- [ ] Audit logging working
- [ ] No errors in logs

## Incident Response Readiness

### Team Preparation

- [ ] Incident response team identified
- [ ] Contact information updated
- [ ] On-call schedule established
- [ ] Escalation procedures documented

### Procedure Testing

- [ ] Runbooks tested
- [ ] Backup/restore procedures tested
- [ ] Rollback procedures tested
- [ ] Incident communication templates prepared

## Automated Verification

Run this before deployment, with the deployment's own variables:

```bash
sawabona config validate
```

It loads the configuration through the same function the server uses, so it
refuses everything the server would refuse at start-up, with the reason:

- a JWT secret left at its default or a known placeholder, outside development;
- a missing or short edge secret outside development;
- migrations on boot outside development;
- TOTP on without a usable secret, or an IP allowlist on and empty;
- `SAWABONA_WEBHOOKS__ALLOW_PRIVATE_DESTINATIONS=true` or
  `SAWABONA_WEBHOOK_TRUSTED_SUFFIXES` still set (the other retired variables
  only log a warning), or an environment variable spelled with one underscore
  that disagrees with `SAWABONA_SERVER__ENVIRONMENT`.

Then it connects to the database.

The rest is checked by the repository's CI, on demand: `cargo audit` and secret
scanning (`security.yml`), and a release build of every binary
(`smoke-tests.yml`).

There is no script that probes a running deployment's headers or rate limit.
Check them by hand against the live host:

```bash
curl -sI https://<engine>/health        # security headers
```

## Sign-Off

- [ ] Security Lead: \_\_\_\_\_\_\_\_\_\_ Date: \_\_\_\_\_\_
- [ ] Operations Lead: \_\_\_\_\_\_\_\_\_\_ Date: \_\_\_\_\_\_
- [ ] Engineering Lead: \_\_\_\_\_\_\_\_\_\_ Date: \_\_\_\_\_\_
