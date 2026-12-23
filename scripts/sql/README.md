# Restricted database account + an audit trail the database writes

## The problem

Out of the box, the Sawabona API and CLI connect to PostgreSQL with whatever role
`SAWABONA_DATABASE__URL` names — on most installations, a superuser.

A superuser can disable a trigger, rewrite a table, delete a log. Every
protection placed in the database is therefore removable by the application
itself — and by anyone who obtains its password.

Two concrete consequences:

1. `trg_prevent_revoked_license_delete`, meant to stop a revoked licence from
   being deleted, is decorative. One command turns it off.
2. `license_audit_log` is written only by the application. A change made in
   `psql` leaves no trace at all.

None of this is specific to Sawabona. Any application wired to its own database
as a superuser has the same defect, whatever the product.

## The fix, in two halves

| Half | Where it lives | Why |
|---|---|---|
| The audit trail — schema `audit`, table `license_db_audit`, and the trigger on `licenses` | **the migrations** (`run_license_db_audit_migration`) | every database must have it |
| The restricted role `sawabona_app` | `01_app_role.sql`, run by hand | it needs a password, and a migration must not choose one |

The trail is worthless without the role: under a superuser the trigger comes
straight off.

**The trail must NOT be a hand-run script.** A protection applied out of band
exists on the one database somebody remembered and nowhere else — not on a fresh
install, a restored backup, a second region, or a test database — and the two
are indistinguishable from the outside. That is the exact failure mode this
trail exists to catch, so it has no business being installed that way.
`sawabona db migrate` puts it everywhere.

Moving it changed no guarantee: migrations run under the owning role, so the
trigger belongs to the owner, and the application connects as a role that owns
no table. In PostgreSQL only an owner may disable a trigger.

## Two trails, two readers

Do not merge them.

| Question | Table | Who reads it |
|---|---|---|
| What did the application do? | `public.license_audit_log` | the customer, through the API |
| What happened to the data? | `audit.license_db_audit` | the operator, in SQL |

Pouring the second into the first puts `db:postgres` in a customer's history and
skews the product's counts.

`audit` is a **separate schema** rather than a table in `public` because script
01 sets default privileges on `public` so future migrations stay reachable by the
application. An audit table created in `public` inherited those rights, and the
application could erase it. `sawabona_app` has no `USAGE`
on `audit`, so:

```
read   : ERROR: permission denied for schema audit
write  : ERROR: permission denied for schema audit
delete : ERROR: permission denied for schema audit
```

## And yet the server has to know the trail is current

The server checks its schema at start-up and refuses to serve one that is
behind — a deploy that missed a migration would otherwise go green and answer
500 from the trigger on the first write. The trail is part of that schema, and
the application may not look at it. Those two facts met head-on: a probe
written against `information_schema` saw nothing in `audit`, reported the
whole schema missing, and refused to start a database that was perfectly
current.

`public.sawabona_audit_schema_ok()` is the way out, and it gives nothing away:

- **owned by the migration role**, `SECURITY DEFINER`, so it looks with the
  owner's eyes and not the caller's;
- **no arguments**, and `SET search_path = pg_catalog, pg_temp`, so nothing a
  caller controls reaches the body;
- **answers a boolean.** Not which object is absent — the application has no
  business enumerating the shape of the log that watches it. An operator who
  needs the detail runs `sawabona db migrate`, which reports each one.

The expected set is compiled into the function from
`sawabona-core/src/db/schema_contract.txt`, so the file the boot probe reads
for `public` and the body that answers for `audit` are one source.

Step 3 below grants `EXECUTE` on it. `CREATE FUNCTION` already grants it to
`PUBLIC`; the line is there so a deployment that has tightened the default
finds it, instead of a server refusing to start with `permission denied for
function`.

## Order of operations

### 1. Stop migrating at startup

Migrating requires the right to create tables. A server that migrates on every
boot therefore has to stay that powerful for its whole life.

```bash
SAWABONA_DATABASE__AUTO_MIGRATE=false
```

Migrations move to a separate command, run under the owning account:

```bash
SAWABONA_DATABASE__URL="postgres://postgres:<password>@<host>:5432/sawabona" \
  sawabona db migrate
```

In development and in tests the default stays `true`, so nothing changes there.

> **A shipped migration no longer applies itself.** That is the whole point of
> this switch, and it is the part that surprises anyone else working on the
> repository: merging a migration and watching the deploy go green no longer
> means the schema moved. Someone has to run the command. Say so in the pull
> request that carries a migration.

### 2. Migrate first, restrict second

The schema has to be current **before** the application loses the right to
change it.

```bash
sawabona db migrate                # under the owning account
```

### 3. Create the role

```bash
psql -h <host> -U postgres -d sawabona \
     -v app_password="'<strong-password>'" \
     -f scripts/sql/01_app_role.sql
```

The script ends by printing `super = f` and `tables_owned = 0`. If either
differs, stop there.

### 4. The audit trail installs itself

Nothing to do: step 2 put it there. `sawabona db migrate` creates the
`audit` schema, its table, and the trigger on `licenses`. It is idempotent, so a
database that already had them from the old hand-run script is left as it is.

### 5. Switch the application over

```bash
SAWABONA_DATABASE__URL="postgres://sawabona_app:<password>@<host>:5432/sawabona"
SAWABONA_DATABASE__AUTO_MIGRATE=false
```

Restart. The server must no longer print `Database migrations completed`.

### 6. Verify

```sql
-- Expected: super = f
SELECT rolname, rolsuper FROM pg_roles WHERE rolname = 'sawabona_app';

-- Expected: two triggers, trg_prevent_revoked_license_delete and
-- trg_audit_license_change, both enabled (tgenabled = 'O')
SELECT tgname, tgenabled FROM pg_trigger t
  JOIN pg_class c ON c.oid = t.tgrelid
 WHERE NOT tgisinternal AND c.relname = 'licenses';
```

Then create a licence through the API and check it lands in **both** trails:
`activate` in `license_audit_log`, `INSERT` by `sawabona_app` in
`audit.license_db_audit`.

## Detecting a write that bypassed the application

It **counts**; it does not correlate in time.

```sql
WITH db AS (
    SELECT license_id, count(*) AS db_writes, max(occurred_at) AS last_write
      FROM audit.license_db_audit GROUP BY license_id),
     app AS (
    SELECT license_id, count(*) AS app_acts
      FROM license_audit_log
     WHERE event IN ('activate', 'revoke', 'rotate') GROUP BY license_id)
SELECT db.license_id, db.db_writes, coalesce(app.app_acts, 0) AS app_acts,
       db.last_write
  FROM db LEFT JOIN app USING (license_id)
 WHERE db.db_writes > coalesce(app.app_acts, 0)
 ORDER BY db.last_write DESC;
```

Each of these three application acts writes exactly one row in `licenses`:

```
activate -> INSERT        revoke -> UPDATE status        rotate -> UPDATE key_hash
```

So for a given licence, more database writes than application acts can mean someone
wrote somewhere other than through the application:

```
              license_id              | db_writes | app_acts
 c8a98112-a5c9-4f87-a387-e15153b5fb45 |         3 |        2
```

Other things the engine does to a licence — a renewal, a suspension, a plan
change, a transfer — also update its row without one of these three events, so
a licence that went through one of them appears in the list too. Check those
against `license_audit_log` and the webhook history before suspecting anyone.

**Why not correlate on time.** The first version looked, for each database
write, for an application act within five seconds. It detected nothing: the
create, the revoke and a direct change all fell in the same window, so every row
found a neighbour. Counting is not fooled by simultaneity.

A false positive makes you look; a false negative hides tampering. The detector
leans towards reporting.

## Rolling back

Point `SAWABONA_DATABASE__URL` back at the owning account and restart. That is
the whole rollback: the engine regains its rights and everything works as
before. The `sawabona_app` role can stay — it gets in nobody's way.

Dropping the trigger is a separate decision, and the migration puts it back on
the next run, so do it only alongside removing
`run_license_db_audit_migration`:

```sql
DROP TRIGGER trg_audit_license_change ON licenses;
DROP FUNCTION sawabona_audit_license_change();
-- The trail already written survives uninstalling the trigger. Drop it only if
-- you genuinely want to lose the history:
-- DROP SCHEMA audit CASCADE;
```

## What this does not cover

- **Only `licenses` is audited by the database.** `plans`, `products` and the
  payment provider configuration are not. Same pattern applies if you want them.
- **The table owner keeps every right.** The audit holds against a compromised
  application and against `psql` access with the application's credentials. Not
  against someone holding the `postgres` password.
- **Network exposure is a separate matter.** A database reachable from outside
  the host's network is protected by none of this; close it at the network level.
