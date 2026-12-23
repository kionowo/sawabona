# Secrets Management

The engine reads every secret from its environment. It has no client for a
secret store: a secret manager — AWS Secrets Manager, Azure Key Vault, your
platform's variables — is used by having it put the value into the process's
environment.

Any `SAWABONA_<NAME>` can instead be given as `SAWABONA_<NAME>_FILE`, the path
of a file holding the value — what Docker and Kubernetes secrets mount (for
example `SAWABONA_JWT__SECRET_FILE=/run/secrets/jwt_secret`). One trailing
newline is removed. Setting both forms of one variable, or naming a file that
cannot be read, stops the start.

## The secrets

| Variable | What it protects | Without it |
|---|---|---|
| `SAWABONA_DATABASE__URL` | The database credentials | The engine does not start. |
| `SAWABONA_JWT__SECRET` | The licence tokens `/validate` issues | Outside development, refused at start-up when left at its default or a known placeholder, or shorter than 32 bytes. |
| `SAWABONA_ENCRYPTION_KEY` | Secrets stored in the database — see [Encryption at Rest](ENCRYPTION-AT-REST.md) | Storing or reading a provider credential, a signing key or a pending key fails. |
| `SAWABONA_API_KEYS__ADMIN_KEYS`, `SAWABONA_ADMIN_API_KEY` | Admin access to the API | No admin route can be called. |
| `SAWABONA_API_KEYS__KEYS`, `__PRODUCT_KEYS`, `__SERVICE_KEYS` | Other API access | — |
| `SAWABONA_SECURITY__EDGE_SECRET` | That requests came through your CDN | Outside development, the engine does not start. |
| `SAWABONA_SECURITY__TOTP_SECRET` | The second factor, when TOTP is on | With TOTP on, the engine does not start. |
| `SAWABONA_CATALOG__SIGNING_KEY_B64` | The signature on entitlements and catalogue snapshots | Entitlements go out unsigned, or the engine does not start when `REQUIRE_SIGNING` is on. |
| `SAWABONA_STRIPE_SECRET_KEY`, `SAWABONA_STRIPE_WEBHOOK_SECRET`, and the other providers' | Payment provider access and webhook verification | That provider cannot be used. |

Every variable, with its format, is in
[Environment Variables](../reference/ENV-VARS-REFERENCE.md).

Payment-provider secrets are read at start-up **only while the database holds
no configuration for that provider**. They are then encrypted with the
encryption key and stored. From then on the engine uses the stored copy: change
it through the Admin API. A variable left set to a different key than the
stored one stops the engine at start-up, naming the variable, rather than being
silently ignored.

## Generating them

```bash
# JWT secret, edge secret, API keys
python -c "import secrets; print(secrets.token_urlsafe(48))"

# Encryption key and catalogue signing seed: exactly 32 bytes, base64
python -c "import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())"

# TOTP secret
python -c "import base64,os; print(base64.b32encode(os.urandom(20)).decode())"
```

## API keys are stored as hashes

The engine needs to recognise a management API key, not to hold it. Each entry
of `SAWABONA_API_KEYS__KEYS`, `__ADMIN_KEYS`, `__TEST_KEYS`, `__READONLY_KEYS`,
`__PRODUCT_KEYS` (the part before `:`), `__SERVICE_KEYS`, `api_keys.key_tenants`
and `SAWABONA_ADMIN_API_KEY` is therefore either:

- **an Argon2id hash** (PHC string, `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>`),
  verified with Argon2 — whoever reads the variables learns nothing that
  authenticates; or
- **the key itself**, accepted during the transition, compared in constant
  time, and reported at every start by a warning that names the variable.

```bash
printf '%s' "$KEY" | sawabona key hash      # or run it and type at the hidden prompt
```

The command prints the hash and nothing else; it never echoes the key, needs no
configuration and opens no connection. Each run uses a fresh salt, so two
hashes of one key differ and both verify. A list may hold a different hash of
the same key than another list: entries are matched by the key they verify,
not by string.

`SAWABONA_API_KEYS__REQUIRE_HASHED=true` refuses to start while any plaintext
entry remains. A value that starts with `$` but is not a complete Argon2id
hash always stops the start: a shell or a compose file that expanded
`$argon2id` must not turn a hash into a "plaintext key" nobody holds. In a
`.env` read by docker compose, write each `$` as `$$`.

**Cost.** One Argon2id verification takes about 23 ms (one core of an
i7-7700). The engine remembers, for the life of the process, the outcome of
each (presented key, stored hash) pair, keyed by an HMAC under a random key
drawn at start; a key costs its verifications once per process (about 155 ms
for the first request when eight hashes are configured and the key is the
last) and about 2 µs per lookup after that. A key nobody holds is compared with
every stored hash, and is not cacheable in any useful way. So the verification
of a key not yet seen runs on the blocking pool, not on a request worker, and
only half the cores (at most eight) do it at once; a request waits up to five
seconds for its turn, holding no thread, and is then answered 503
`service_unavailable`. Keys that have authenticated once never wait. Clients
should retry a 503 — briefly after each deploy, every key is new to the
process.

**What is in the database is already hashed.** Licence keys
(`licenses.key_hash`, `revoked_keys.key_hash`) and catalogue read tokens
(`read_tokens.token_hash`) are stored as SHA-256 of a random value — 80
random bits in a licence key by default (`SAWABONA_LICENSE__KEY_LENGTH`, 20 hex
characters, at least 16), 256 in a read token — which is what lets them be
looked up by index; Argon2's salt would make that impossible, and its work
factor adds little to a value nobody can guess.
Provider credentials and webhook secrets are encrypted, not hashed, because the
engine has to use them. No management API key is stored in the database.

## Checking them before a deployment

```bash
sawabona config validate
```

It runs the server's own start-up checks against the variables it is given —
placeholder secrets, missing edge secret, TOTP without a secret — and then
connects to the database.

## Changing them

**JWT secret.** Change the variable and restart. Every licence token signed
with the old secret stops verifying; SDKs validate again and get a new one.
Tokens last at most 24 hours, so nothing older is outstanding.

**Encryption key.** Never replace it outright: rows sealed with the old key
would no longer open. Add a new version and keep the old one for reading — the
steps are in [Encryption at Rest](ENCRYPTION-AT-REST.md#rotating-the-key).

**Catalogue signing key.** Clients pin the public key. Publish the new key id
(`SAWABONA_CATALOG__SIGNING_KEY_ID`) in the SDKs first, wait for them to be
deployed, then switch the signer.

**API keys.** Add the new key's hash to the list, move each caller to it, then
remove the old entry. A key in the list works; a key out of it is refused at
once.

**Payment-provider keys.** Rotate at the provider, then update the stored copy
through the Admin API (`PUT /api/v1/admin/payments/providers/{provider}`).
Changing the environment variable does not change the stored copy; once a copy
is stored, remove the variable or keep it equal to that copy, since a variable
that disagrees with it stops the next start.

## Practice

- One set of secrets per environment. A development key must not open
  production.
- The engine never logs a secret value. Keep it that way in what surrounds it:
  do not echo variables in CI logs.
- Keep the encryption key out of the database's backups.

## Troubleshooting

```bash
env | grep '^SAWABONA_' | cut -d= -f1   # which variables are set, values hidden
sawabona config validate                 # what the server would refuse, and why
sawabona config show                     # the configuration in force, password masked
```
