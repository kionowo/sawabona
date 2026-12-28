# Sawabona Threat Model

**Architecture:** Multi-Tenant Rust

This document identifies potential security threats to the Sawabona licensing platform and describes mitigation strategies.

## Table of Contents

1. [System Overview](#system-overview)
2. [Assets](#assets)
3. [Threat Actors](#threat-actors)
4. [Threat Scenarios](#threat-scenarios)
5. [Mitigations](#mitigations)
6. [Risk Assessment](#risk-assessment)

---

## System Overview

Sawabona is a licensing and monetization platform built with Rust that:

- Validates software licenses via REST API (Actix-web)
- Manages payment provider integrations (4 offered providers: Stripe, Paddle, Mollie, pawaPay; 2 legacy adapters remain: PayPal, Flutterwave) and app-store purchases
- Enforces license quotas and features
- Provides cryptographic proof validation (Geometric Proof system)
- Serves multiple tenants (ISVs) and their products from one deployment; requests without a tenant fall back to `tenancy.default_tenant` (default `"default-tenant"`). See [Cross-Tenant Isolation](#cross-tenant-isolation).

### Architecture Components

1. **API Server** (Actix-web, Rust)
2. **Database** (PostgreSQL with SQLx)
3. **Payment Providers** (Plugin-based, 4 offered providers and 2 legacy adapters)
4. **Cryptography** (Geometric Proof, HKDF/HMAC-SHA256, AES-256-GCM, Ed25519)
5. **Client SDKs** (nine languages — see [SDKs](../SDKS.md))
6. **CLI** (Rust-based administration tool)

---

## Assets

### Critical Assets

1. **License Keys**: Unique identifiers for software licenses
2. **API Keys**: Authentication credentials for API access
3. **Admin API Keys**: Full access to the management API
4. **Customer Data**: Email addresses, names, payment info
5. **Usage Data**: Telemetry and usage statistics
6. **Cryptographic Keys**: Ed25519 signing seeds, JWT secrets, encryption keys (the Geometric Proof keys are derived from the license keys)

### Data Classification

- **Highly Sensitive**: API keys, admin credentials, cryptographic keys
- **Sensitive**: License keys, customer data
- **Internal**: Usage data, telemetry
- **Public**: Product information, pricing

---

## Threat Actors

### 1. Malicious Users

**Motivation**: Bypass license restrictions, use software without paying

**Capabilities**:

- Reverse engineering
- Network traffic analysis
- License key sharing
- Automated attacks

### 2. Competitors

**Motivation**: Steal customer data, disrupt service

**Capabilities**:

- Advanced technical skills
- Resources for sustained attacks
- Social engineering

### 3. Script Kiddies

**Motivation**: Vandalism, reputation

**Capabilities**:

- Using existing tools
- Basic attacks (DDoS, SQL injection)

### 4. Insider Threats

**Motivation**: Financial gain, revenge

**Capabilities**:

- Internal system access
- Knowledge of vulnerabilities
- Legitimate credentials

---

## Threat Scenarios

### T1: License Key Theft

**Description**: Attacker steals valid license keys to use software without authorization.

**Attack Vectors**:

- Database breach
- Man-in-the-middle attack
- Social engineering
- Insider threat

**Impact**: HIGH

- Revenue loss
- Customer trust damage
- Legal liability

**Mitigations**:

- Device binding and activation limits (each new device takes an activation)
- Key rotation and revocation (a rotated key is tombstoned)
- Encryption in transit (HTTPS)
- Licence keys stored only as SHA-256 hashes

### T2: License Key Sharing

**Description**: Legitimate users share license keys with unauthorized users.

**Attack Vectors**:

- Posting keys online
- Sharing with friends/colleagues
- Selling keys on black market

**Impact**: MEDIUM

- Revenue loss
- Quota abuse

**Mitigations**:

- Device binding and per-licence activation limits
- Transfer allowance (`max_transfers_per_month`) on releasing a seat
- Usage records and the licence audit log, for the vendor to review
- Manual suspension or revocation

### T3: API Abuse

**Description**: Attacker floods API with validation requests to cause denial of service or discover valid keys.

**Attack Vectors**:

- Brute force attacks
- DDoS attacks
- Automated scanning

**Impact**: MEDIUM

- Service disruption
- Increased costs
- Potential key discovery

**Mitigations**:

- Rate limiting (per client IP; per-key limiting is not implemented)
- Unknown-key attempts recorded in the audit log
- API key authentication
- A CDN/WAF in front of the engine (yours to provide)

### T4: Admin API Key Compromise

**Description**: Attacker obtains an admin API key or reaches the management API with one.

**Attack Vectors**:

- Leaked configuration or CI logs
- Phishing
- Compromised operator machine
- Brute force

**Impact**: CRITICAL

- Full system compromise
- Data breach
- Service disruption

**Mitigations**:

- Optional TOTP second factor for API-key requests
- Optional IP allowlist
- Least-privilege keys (read-only, product-scoped, tenant-bound)
- Audit logging
- Rate limiting (per client IP; failed API-key attempts are not counted or locked out)

### T5: SQL Injection

**Description**: Attacker injects malicious SQL to access or modify database.

**Attack Vectors**:

- Unsanitized user input
- Vulnerable API endpoints

**Impact**: CRITICAL

- Data breach
- Data corruption
- System compromise

**Mitigations**:

- Parameterised queries only (SQLx binds)
- Input validation via Actix-web extractors
- Least privilege database access
- Web Application Firewall (WAF)
- Regular security audits
- Rust's type system prevents many injection vectors

### T6: Man-in-the-Middle (MITM)

**Description**: Attacker intercepts communication between client and server.

**Attack Vectors**:

- Unencrypted HTTP
- Compromised network
- DNS spoofing

**Impact**: HIGH

- License key theft
- Credential theft
- Data tampering

**Mitigations**:

- HTTPS/TLS (terminated in front of the engine)
- HSTS headers
- Ed25519-signed entitlements, verified by the client against a pinned public key
- Secure DNS (DNSSEC)

### T7: Reverse Engineering

**Description**: Attacker reverse engineers client SDK to bypass validation.

**Attack Vectors**:

- Decompilation
- Debugging
- Code analysis

**Impact**: MEDIUM

- License bypass
- Intellectual property theft

**Mitigations**:

- Server-side validation (never trust client)
- Geometric Proof cryptographic challenge-response
- Signed entitlements the client checks on every load, online and offline
- No obfuscation: the proof kernel is public, and the protocol does not depend on hiding it
- Device binding and activation limits

### T8: Insider Threat

**Description**: Authorized user abuses access to steal data or disrupt service.

**Attack Vectors**:

- Database access
- Admin API access
- API key misuse

**Impact**: CRITICAL

- Data breach
- Service disruption
- Reputation damage

**Mitigations**:

- Principle of least privilege
- Audit logging
- Access reviews
- Background checks
- Separation of duties
- Monitoring and alerting

### T9: Payment Provider API Key Compromise

**Description**: Attacker gains access to payment provider API keys stored in the system.

**Attack Vectors**:

- Database breach
- Memory dump attacks
- Unencrypted configuration files
- Insider threat
- Supply chain attack

**Impact**: CRITICAL

- Unauthorized transactions
- Financial fraud
- Customer payment data exposure
- Reputation damage

**Mitigations**:

- AES-256-GCM encryption at rest for API keys
- Encryption key held in the environment, never in the database
- Secrets from a secret manager, as variables or `_FILE` files
- Least privilege database access
- Key rotation policies
- Webhook signature verification

### T10: Webhook Spoofing

**Description**: Attacker sends forged webhook events to manipulate payment status.

**Attack Vectors**:

- Replaying captured webhooks
- Forging webhook signatures
- Man-in-the-middle attacks

**Impact**: HIGH

- Fraudulent payment confirmations
- Revenue loss
- Customer disputes

**Mitigations**:

- Verification of every webhook, with the provider's own signature scheme;
  Mollie, which signs nothing, by reading the payment back from its API
- Timestamp validation where the provider signs one (prevent replay attacks)
- Webhook event ID tracking (prevent duplicates)
- HTTPS/TLS enforcement
- Rate limiting on webhook endpoints
- Webhook event logging and audit trail

---

## Mitigations

### Implemented

✅ **Authentication & Authorization**

- API-key authentication (`Authorization: ApiKey`) for management endpoints
- JWT token validation for license operations
- Coarse roles per key: read-only, write, admin; tenant- and product-scoped keys

✅ **Encryption**

- HTTPS/TLS at your proxy, with HSTS sent by the engine
- AES-256-GCM encryption at rest for payment provider API keys and other stored secrets
- SHA-256 hashing of licence keys
- Webhook signature verification
- JWT signing with HS256; entitlements signed with Ed25519

✅ **Input Validation**

- Serde deserialization with validation
- Actix-web extractors (type-safe request parsing)
- Parameterised SQLx queries (prevents SQL injection)

✅ **Rate Limiting**

- Token bucket algorithm (100 req/sec, burst 50 by default)
- One global limiter keyed by client IP, applied to every route
- Not implemented: per-API-key, per-licence and per-endpoint limits

✅ **Audit Logging**

- Licence events logged (validation, activation, revocation, rotation, transfer)
- Payment webhook event logging
- Unknown-key attempts logged

✅ **Cryptographic Security**

- Geometric Proof system (cryptographic challenge-response)
- Ed25519-signed entitlements and offline tokens
- Secure random number generation

✅ **Database Security**

- Parameterized queries (prevents SQL injection)
- PostgreSQL with SSL/TLS support
- Least privilege database user

✅ **Payment Provider Security**

- Plugin-based architecture (isolated provider code)
- Encrypted API key storage
- Webhook signature verification
- Provider health checks
- Webhook event deduplication

### Cross-Tenant Isolation

One deployment serves several tenants (ISVs). What keeps them apart:

- **Rows carry `tenant_id`.** Tenant-owned resources (products, licences,
  usage rights, payment configuration, signing keys) are stored with their
  tenant and checked against the caller's.
- **A tenant-bound API key cannot speak for another tenant.** An `X-Tenant-Id`
  that disagrees with the key's tenant is refused with 403
  (`middleware/tenant.rs`), and `enforce_tenant_ownership` refuses a resource
  of another tenant. An unbound gateway or operator key still selects the
  tenant explicitly — multiplexing tenants is its job, so it must be kept
  server-side.
- **Product-scoped keys** reach only their products
  (`middleware/product_scope.rs`).
- **Test and live are separate.** A test key cannot read or act on a live
  licence or subscription (`enforce_license_environment`).
- **Per-tenant signing keys.** A tenant that registers its own Ed25519 seed has
  it stored encrypted in `tenant_signing_keys`, bound to that tenant; one
  tenant's entitlements cannot be signed with another's key.
- **Payments stay on the seller's account.** An existing subscription is
  managed only on the account recorded when it was sold, with no fallback.

**Not covered:** the rate limiter is per client IP, not per tenant, so one
tenant's traffic shares the budget of everyone behind the same address.

See also [ENCRYPTION-AT-REST](ENCRYPTION-AT-REST.md).

### Not implemented

⏳ **Security features**

- IP allowlist per licence (the allowlist is global)
- Concurrent session limits
- Automatic suspension on suspicious activity

⏳ **Advanced Monitoring**

- Real-time anomaly detection
- Automated threat response
- Security dashboards
- Webhook delivery monitoring

⏳ **Penetration Testing**

- External security audit
- Vulnerability assessment
- Bug bounty program

---

## Risk Assessment

| Threat                              | Likelihood | Impact   | Risk Level | Status              |
| ----------------------------------- | ---------- | -------- | ---------- | ------------------- |
| T1: License Key Theft               | Medium     | High     | **HIGH**   | Mitigated           |
| T2: License Key Sharing             | High       | Medium   | **MEDIUM** | Mitigated           |
| T3: API Abuse                       | Medium     | Medium   | **MEDIUM** | Mitigated           |
| T4: Admin API Key Compromise        | Low        | Critical | **HIGH**   | Mitigated           |
| T5: SQL Injection                   | Low        | Critical | **LOW**    | Mitigated           |
| T6: MITM Attack                     | Low        | High     | **MEDIUM** | Mitigated           |
| T7: Reverse Engineering             | High       | Medium   | **MEDIUM** | Partially Mitigated |
| T8: Insider Threat                  | Low        | Critical | **MEDIUM** | Partially Mitigated |
| T9: Payment Provider API Key Breach | Low        | Critical | **HIGH**   | Mitigated           |
| T10: Webhook Spoofing               | Low        | High     | **MEDIUM** | Mitigated           |

---

## What Rust Brings

1. **Memory Safety**: Rust's ownership system prevents buffer overflows, use-after-free, and other memory safety issues
2. **Type Safety**: Compile-time type checking prevents many classes of bugs
3. **Performance**: Rust's performance reduces attack surface from resource exhaustion
4. **Cryptography**: Maintained Rust crypto crates (`aes-gcm`, `hmac`, `hkdf`, `ed25519-dalek`) with no FFI
