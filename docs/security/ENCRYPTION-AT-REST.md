# Encryption at Rest

The engine encrypts the secrets it stores in its own database, so a copy of the
database alone does not hand them over. The key never goes in the database: it
comes from the environment of the process that runs the engine.

## What is encrypted

| Data | Where | Bound to |
|---|---|---|
| Payment-provider credentials: API keys and webhook secrets | the provider configuration tables | — |
| A vendor's entitlement signing key (the Ed25519 seed) | `tenant_signing_keys` | the tenant id |
| Outgoing-webhook endpoint secrets | `webhook_endpoints` | the endpoint id |
| Licence keys waiting to be delivered after a payment | `pending_license_keys` | the licence id |
| Payment webhooks that could not be processed (dead letters) | `failed_webhook_events` | the row id |

"Bound to" is associated data: a ciphertext sealed for one tenant or endpoint
does not open for another, so a row copied across does not decrypt.

Everything else — licences, products, plans, devices, audit rows — is stored in
clear. Licence keys themselves are stored as a SHA-256 hash, never in clear.

## The algorithm

AES-256-GCM, with a random 12-byte nonce per value. The stored form is
base64 of a small JSON object holding the key version, the nonce and the
ciphertext with its authentication tag. The 32-byte key is used directly; no
key is derived from it.

The code is `sawabona-core/src/crypto/encryption.rs`.

## The key

```bash
# 32 random bytes, base64
python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Set it as `SAWABONA_ENCRYPTION_KEY`. The former `ENCRYPTION_KEY` name is no
longer accepted: if it is present, start-up is refused with an error naming
`SAWABONA_ENCRYPTION_KEY`. Standard, URL-safe and unpadded base64 are all
accepted; the value must decode to exactly 32 bytes.

Without a key, the engine cannot store or read any of the data above, and the
operations that need it fail with an error naming the variable. The one
exception is a dead letter: without a key its raw payload is dropped rather
than stored in clear, and only a non-sensitive summary of the event is kept.

## Rotating the key

Each ciphertext records the version of the key that sealed it, so old and new
can live side by side:

1. Give the new key a version: `SAWABONA_ENCRYPTION_KEY=<new>` and
   `SAWABONA_ENCRYPTION_KEY_VERSION=2`.
2. Keep the old one for reading: `SAWABONA_ENCRYPTION_KEYS=1:<old>`.
3. Restart. New writes use version 2; rows sealed with version 1 still open.

There is no command that re-encrypts every row. A row moves to the new key when
it is written again — a provider configuration saved through the Admin API, for
example. Keep the old key in `SAWABONA_ENCRYPTION_KEYS` for as long as rows
sealed with it exist.

## What is not covered

- **The database connection.** Use TLS (`sslmode=require` or stricter in
  `SAWABONA_DATABASE__URL`).
- **The disk.** Encrypt the volume at the storage or platform level.
- **Backups.** A `pg_dump` contains the ciphertexts, which is fine, and nothing
  that decrypts them — as long as the key is not stored next to the dump.

## When decryption fails

The engine says which value it could not open. The usual causes:

- the key changed and the old one is not in `SAWABONA_ENCRYPTION_KEYS`;
- the row was copied from another tenant or endpoint, so its associated data
  no longer matches;
- the row was altered.

## See also

- [Environment Variables](../reference/ENV-VARS-REFERENCE.md) — the three key
  variables.
- [Secrets Management](SECRETS-MANAGEMENT-GUIDE.md) — where each secret comes
  from.
