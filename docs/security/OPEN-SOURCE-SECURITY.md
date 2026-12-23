# Public Algorithms, Private Keys

## Philosophy

Sawabona follows **Kerckhoffs's principle**: security must depend on the
secrecy of keys, not on the secrecy of algorithms.

> "A cryptosystem should be secure even if everything about the system, except
> the key, is public knowledge."

So the code is published and the keys are not. The engine is
**source-available** under the Business Source License 1.1 (it converts to
Apache-2.0 on 2030-12-23); the geometric-proof kernel that runs on your
customers' machines (`sawabona-proof`, `sawabona-proof-ffi`) is **open source**
under Apache-2.0. Anyone can read and review either. None of them holds a
secret.

## What is public

### Algorithms and protocols

- **Geometric Proof**: the challenge-response protocol a client answers to
  validate a licence — see [Geometric Proof](GEOMETRIC-PROOF.md)
- **Key derivation**: HKDF-SHA256 (RFC 5869) for the proof secrets
- **Message authentication**: HMAC-SHA256
- **Encryption at rest**: AES-256-GCM — see [Encryption at Rest](ENCRYPTION-AT-REST.md)
- **Signatures**: Ed25519 on entitlements, offline tokens and catalogue
  snapshots — see [Entitlement signing](ENTITLEMENT-SIGNING-ED25519.md)

### Documentation and code

- The API, the configuration and the database schema
- The whole source code, in a public repository
- Known-answer test vectors an independent verifier can check itself against

## What is private

These are yours, and the engine reads them from its environment (or from a
file named by the matching `_FILE` variable) — see
[Secrets Management](SECRETS-MANAGEMENT-GUIDE.md):

- the encryption key (`SAWABONA_ENCRYPTION_KEY`) and any previous key versions;
- the Ed25519 signing seeds: the catalogue key and any key a vendor registers;
- the JWT secret that signs licence tokens;
- the API keys, the edge secret and the TOTP secret;
- the payment-provider credentials (Stripe, Paddle, PayPal, Mollie,
  Flutterwave, pawaPay).

And the data: your customers, their licences and payments, and the database
credentials.

## Why publishing the algorithms does not weaken them

1. **Review.** Anyone — your customers, an auditor, a cryptographer — can check
   the implementation instead of trusting it.
2. **Verification without us.** A signed entitlement can be checked offline
   with the public key alone; a licence proof can be recomputed with the
   published kernel by anyone who holds the licence key.
3. **No security through obscurity.** A secret algorithm is one reverse
   engineering away from being public anyway; what an attacker lacks is the
   key.

What does the work:

- **Key secrecy.** Every proof is keyed to the licence key; every entitlement is
  signed with a seed only the engine holds.
- **Standard primitives.** AES-256-GCM, HKDF-SHA256, HMAC-SHA256 and Ed25519,
  from maintained Rust crates.
- **Constant-time comparisons** of proofs and of plaintext API keys; a
  hashed API key is verified with Argon2id.

## Key management

There is no HSM or cloud-KMS integration: the keys live in the process
environment of the engine you run, so where they are stored before that is
your platform's choice (a secret manager, Docker or Kubernetes secrets, your
host's variables).

Rotation is manual and versioned. The encryption keyring keeps old key versions
for reading while new writes use the current one
([Rotating the key](ENCRYPTION-AT-REST.md#rotating-the-key)); signing keys rotate
by key id, published to clients before the signer switches. Nothing rotates on a
schedule by itself.

## What the engine protects, and what it does not

- **Stored secrets** — provider credentials, signing seeds, outgoing-webhook
  secrets, pending licence keys, undeliverable payment webhooks — are encrypted
  at rest with AES-256-GCM.
- **Licence keys** are stored as SHA-256 hashes, never in clear.
- **Everything else** — licences, products, plans, devices, audit rows — is
  stored in clear: protect the database, its disk and its backups.
- **Audit.** Licence events (validations, activations, revocations, key
  rotations, transfers, offline tokens, unknown-key attempts) are recorded in
  the engine's audit table. Individual cryptographic operations are not logged.

See the [Threat Model](THREAT-MODEL.md) for the threats considered.

Sawabona holds no compliance certification (PCI-DSS, SOC 2, ISO 27001…). What
your deployment needs for one is yours to establish.

## Before production

Work through the [Production Security Checklist](PRODUCTION-SECURITY-CHECKLIST.md)
and run `sawabona config validate` with the deployment's variables.

## Reporting a vulnerability

1. **Do not** open a public GitHub issue.
2. **Report privately** to support@sawabona.dev.
3. **Include** a description, the impact and the steps to reproduce.
4. **Do not test** against `api.sawabona.dev` or `license.sawabona.dev`: run
   the engine yourself.
5. **Allow time**: disclosure is coordinated with you.

## Standards

- [NIST Cryptographic Standards](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines)
- [OWASP Cryptographic Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)
- [RFC 8032 - Ed25519](https://tools.ietf.org/html/rfc8032)
- [RFC 5869 - HKDF](https://tools.ietf.org/html/rfc5869)
- [RFC 2104 - HMAC](https://tools.ietf.org/html/rfc2104)
