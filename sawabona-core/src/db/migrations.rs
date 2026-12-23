//! Database migrations

use crate::crypto::encryption::decode_encrypted_secret;
use crate::error::Result;
use crate::models::LEGACY_PAYMENT_ACCOUNT;
use sqlx::Pool;
use sqlx::Postgres;
use tracing::{info, warn};

/// Run all database migrations
/// Every provider's configuration table.
///
/// **One list, because five copies of it is how a column lands on four tables
/// and not the fifth.** That happened: `billing_interval` was added to four
/// mapping tables and missed the one added last, and nothing complains until a
/// renewal has nowhere to read its cadence from. A loop that walks this cannot
/// drift from a loop that walks it too.
const PROVIDER_CONFIG_TABLES: &[&str] = &[
    "stripe_config",
    "paddle_config",
    "flutterwave_config",
    "paypal_config",
    "mollie_config",
    "pawapay_config",
];

/// Every provider's product-mapping table, with the column holding the
/// provider's own price/plan identifier. See [`PROVIDER_CONFIG_TABLES`].
///
/// **Retired, and kept only to copy out of.** Every mapping now lives in
/// `provider_price_mappings`, one table with a `provider` column — see
/// [`unify_provider_price_mappings`]. A seventh provider used to need a
/// migration here and an entry in two lists; it now needs neither. The six
/// tables are left in place, unread, so a rollback has something to go back
/// to; a later revision drops them.
const PROVIDER_MAPPING_TABLES: &[(&str, &str, &str)] = &[
    ("stripe_product_mappings", "stripe_price_id", "stripe"),
    ("paddle_product_mappings", "paddle_price_id", "paddle"),
    (
        "flutterwave_product_mappings",
        "flutterwave_plan_id",
        "flutterwave",
    ),
    ("paypal_product_mappings", "paypal_plan_id", "paypal"),
    ("mollie_product_mappings", "mollie_price_id", "mollie"),
    ("pawapay_product_mappings", "pawapay_price_id", "pawapay"),
];

/// Provider configuration tables that carry a `webhook_secret`.
///
/// Not every provider signs its webhooks. Mollie sends only an identifier and
/// is verified by reading the payment back, so it has no secret to store and
/// an `ALTER` against that column would fail on it.
const SIGNED_WEBHOOK_CONFIG_TABLES: &[&str] = &[
    "stripe_config",
    "paddle_config",
    "flutterwave_config",
    "paypal_config",
];

/// The lock two engines starting at once contend for.
///
/// An arbitrary, fixed number — Postgres advisory locks are just an agreed
/// integer. It only has to be the same in every instance and used by nothing
/// else.
const MIGRATION_LOCK_KEY: i64 = 0x5341_5741_424f_4e41;

/// Run every migration, one instance at a time.
///
/// Two instances starting together used to run this concurrently: both see a
/// table missing, both create it, and one of them fails on a duplicate — during
/// a deploy, when instances are started side by side on purpose. The lock is
/// held on its own connection for the whole run, so the second instance waits
/// and then finds everything already done.
/// Every object this build's migrations create, one per line.
///
/// Generated, not curated — see the header of the file itself.
const SCHEMA_CONTRACT: &str = include_str!("schema_contract.txt");

/// The schema the runtime role reads and writes.
const RUNTIME_SCHEMA: &str = "public";
/// The schema the runtime role may not even look into — see
/// `scripts/sql/01_app_role.sql`. Its objects are verified through
/// [`AUDIT_CHECK_FUNCTION`] rather than read.
const PROTECTED_SCHEMA: &str = "audit";

/// The parameterless `SECURITY DEFINER` function that answers for the
/// protected schema.
const AUDIT_CHECK_FUNCTION: &str = "public.sawabona_audit_schema_ok";

/// One inventory of a live database, as contract lines. `$1` is the schema list.
///
/// **The same text in three places on purpose**: the generator that writes the
/// contract file, the boot probe that compares against it, and the test that
/// holds the file complete. Two spellings of "what the schema is" is how a
/// contract comes to describe something nobody builds.
const SCHEMA_INVENTORY_SQL: &str = r#"
SELECT line FROM (
  -- Columns: type, nullability and DEFAULT. The default is `pg_get_expr` of the
  -- stored node, not the source text somebody typed, so `NOW()` and `now()` are
  -- already the same string — which is why leaving it out was wrong. A column
  -- that loses `DEFAULT now()` still exists, still has its type, and every
  -- INSERT that relied on it starts failing.
  SELECT format('column %I.%I.%I %s %s %s', n.nspname, c.relname, a.attname,
                format_type(a.atttypid, a.atttypmod),
                CASE WHEN a.attnotnull THEN 'NOT NULL' ELSE 'NULL' END,
                CASE WHEN d.adbin IS NULL THEN 'NO DEFAULT'
                     ELSE 'DEFAULT ' || pg_get_expr(d.adbin, d.adrelid) END) AS line
  FROM pg_attribute a
  JOIN pg_class c ON c.oid = a.attrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  WHERE n.nspname = ANY($1) AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped
  UNION ALL
  -- Primary, unique, foreign and check constraints, by DEFINITION and not by
  -- name: a check relaxed in place keeps its name and stops meaning what the
  -- code assumes.
  SELECT format('constraint %I.%I %I %s', n.nspname, c.relname, k.conname,
                pg_get_constraintdef(k.oid))
  FROM pg_constraint k
  JOIN pg_class c ON c.oid = k.conrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = ANY($1) AND k.contype IN ('p','u','f','c')
  UNION ALL
  -- Indexes with their predicate. A partial unique index that loses its WHERE
  -- clause is a different rule, and the one the code was written against is
  -- gone.
  SELECT format('index %s', pg_get_indexdef(i.indexrelid))
  FROM pg_index i
  JOIN pg_class c ON c.oid = i.indrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = ANY($1)
  UNION ALL
  -- Triggers: the ENABLED state and the whole definition. `ALTER TABLE …
  -- DISABLE TRIGGER` leaves the row in `pg_trigger` untouched and flips
  -- `tgenabled` to 'D' — the audit trail then records nothing and everything
  -- still succeeds, which is the exact state it exists to make impossible. The
  -- definition carries the events and the function, so a trigger repointed at
  -- another function under the same name is drift too.
  SELECT format('trigger %I.%I %I enabled=%s %s', n.nspname, c.relname, t.tgname,
                t.tgenabled::text, pg_get_triggerdef(t.oid))
  FROM pg_trigger t
  JOIN pg_class c ON c.oid = t.tgrelid
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = ANY($1) AND NOT t.tgisinternal
  UNION ALL
  -- Functions: who they run as, what search_path they are pinned to, and a
  -- digest of the definition. A body replaced with `RETURN NEW` keeps the name,
  -- the signature and the trigger that calls it, and writes nothing.
  --
  -- A digest and not the text, because a definition is many lines and this file
  -- is one object per line. The line names the function, so "its body changed"
  -- is as actionable as it needs to be. SHA-256 and not md5: a PostgreSQL built
  -- in FIPS mode has no `md5()`, and a probe that errors on the server it was
  -- deployed to is a probe that stops every start-up.
  --
  -- `sawabona_audit_schema_ok` is the exception: its body is GENERATED from the
  -- audit lines of this very file, so recording the body here would make the
  -- file describe itself. Its comment carries a digest of the audit lines the
  -- migration built it from, and that is what is compared — which catches the
  -- case the body would have: expectations changed and the function was not
  -- rebuilt.
  SELECT format('function %I.%I(%s) security=%s config=%s %s',
                n.nspname, p.proname, pg_get_function_identity_arguments(p.oid),
                CASE WHEN p.prosecdef THEN 'definer' ELSE 'invoker' END,
                coalesce(array_to_string(p.proconfig, ' '), '-'),
                CASE WHEN n.nspname = 'public' AND p.proname = 'sawabona_audit_schema_ok'
                     THEN 'contract=' || coalesce(obj_description(p.oid, 'pg_proc'), '(unstamped)')
                     WHEN l.lanname IN ('internal', 'c')
                     THEN 'body=(builtin)'
                     ELSE 'body=' || left(encode(sha256(convert_to(pg_get_functiondef(p.oid), 'UTF8')), 'hex'), 16) END)
  FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  JOIN pg_language l ON l.oid = p.prolang
  WHERE n.nspname = ANY($1) AND p.prokind = 'f'
) q ORDER BY line
"#;

/// The contract, parsed: every non-comment, non-blank line.
fn schema_contract() -> Vec<&'static str> {
    SCHEMA_CONTRACT
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// The schema a contract line belongs to, for splitting runtime from protected.
///
/// Every line carries its schema, but in a different position per class:
/// `column public.t.c …`, `index CREATE … ON public.t …`. Matching on the
/// qualified name is what works for all of them.
fn line_is_in(line: &str, schema: &str) -> bool {
    let needle = format!("{schema}.");
    line.contains(&needle)
}

/// Read a live database's objects in the named schemas, as contract lines.
async fn inventory(pool: &Pool<Postgres>, schemas: &[&str]) -> Result<Vec<String>> {
    let owned: Vec<String> = schemas.iter().map(|s| (*s).to_string()).collect();
    let rows: Vec<(String,)> = sqlx::query_as(SCHEMA_INVENTORY_SQL)
        .bind(&owned)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(|(line,)| line).collect())
}

/// Every object this build expects, read from a live database — used by the
/// generator and by the completeness test, never at boot.
pub async fn schema_inventory(pool: &Pool<Postgres>) -> Result<Vec<String>> {
    inventory(pool, &[RUNTIME_SCHEMA, PROTECTED_SCHEMA]).await
}

/// The body this build generates for the protected-schema checker.
///
/// Built from the contract's `audit` lines, and used TWICE: to install the
/// function, and — at boot, before its answer is believed — to check that the
/// function in the database is still this one. PostgreSQL stores `prosrc`
/// verbatim, so what comes back is byte-for-byte what went in, and the two
/// callers cannot drift because there is one generator.
fn audit_check_body() -> String {
    let expected: Vec<String> = schema_contract()
        .into_iter()
        .filter(|l| line_is_in(l, PROTECTED_SCHEMA))
        .map(|l| l.replace('\'', "''"))
        .map(|l| format!("'{l}'"))
        .collect();

    format!(
        " DECLARE expected text[] := ARRAY[{}]::text[]; actual text[]; \
         BEGIN \
           SELECT COALESCE(array_agg(line), ARRAY[]::text[]) INTO actual FROM ({}) q; \
           RETURN expected <@ actual; \
         END ",
        expected.join(", "),
        SCHEMA_INVENTORY_SQL.replace("$1", &format!("ARRAY['{PROTECTED_SCHEMA}']")),
    )
}

/// Install the parameterless `SECURITY DEFINER` function that answers for the
/// protected schema.
///
/// **Why a function and not a query.** The application connects as a role with
/// no `USAGE` on `audit` — that is the point of the trail, and
/// `scripts/sql/01_app_role.sql` keeps it that way. So the boot probe cannot
/// look at those objects, and a probe written against `information_schema` saw
/// nothing there and reported the whole audit schema missing: the engine
/// refused to start on a database that was perfectly current.
///
/// This is owned by the migration role, runs with its rights, takes no
/// arguments and pins its `search_path`, so nothing a caller controls reaches
/// it. It answers `true` or `false` and nothing else — not which object is
/// absent, because the application role has no business enumerating the shape
/// of the trail that watches it.
///
/// The expected set is written into the body from the contract file, so the
/// two cannot drift: one file, two readers.
async fn install_audit_schema_check(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(&format!(
        "CREATE OR REPLACE FUNCTION {AUDIT_CHECK_FUNCTION}() RETURNS boolean \
         LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
         AS $fn${}$fn$;",
        audit_check_body()
    ))
    .execute(pool)
    .await?;

    // EXECUTE stays with PUBLIC, which `CREATE FUNCTION` grants by default and
    // this states rather than assumes. What it discloses is one boolean about
    // the shape of a schema whose contract is in the open-source tree; what it
    // does NOT do is hand anybody a row, a column name, or a way in.
    sqlx::query(&format!(
        "GRANT EXECUTE ON FUNCTION {AUDIT_CHECK_FUNCTION}() TO PUBLIC"
    ))
    .execute(pool)
    .await?;

    // **The stamp: a version signal, and not proof of anything.** It says which
    // contract this function was built for, which is what an operator reads
    // beside it and what the contract line records. It does NOT say what the
    // body does — a `CREATE OR REPLACE` keeps the comment — so the body is
    // compared separately at boot, in `audit_check_definition_problem`, and the
    // function's answer is not read when it differs.
    sqlx::query(&format!(
        "COMMENT ON FUNCTION {AUDIT_CHECK_FUNCTION}() IS $stamp${}$stamp$",
        audit_contract_digest()
    ))
    .execute(pool)
    .await?;
    Ok(())
}

/// A digest of the audit lines this build expects, as the function's stamp.
///
/// Short on purpose: it goes in a comment that a person reads beside the
/// function, and sixteen hex characters is already far beyond any accident.
fn audit_contract_digest() -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    for line in schema_contract()
        .into_iter()
        .filter(|l| line_is_in(l, PROTECTED_SCHEMA))
    {
        hasher.update(line.as_bytes());
        hasher.update(b"\n");
    }
    format!("audit-contract-{}", hex::encode(hasher.finalize()))[..30].to_string()
}

/// What THIS build needs the schema to have, and what to say when it does not.
///
/// A production engine runs with `auto_migrate = false` and connects as a role
/// with no DDL rights, so a deploy that ships a new column applies nothing: the
/// deploy goes green and the schema stays where it was. That is deliberate —
/// but it used to be silent, and silent means the first customer request is
/// what tells you, as a 500 on a query naming a column nobody added.
///
/// **It checks everything, and it can fail.** The first version held eight
/// objects somebody had picked out of one release's work, and each check ended
/// in `.unwrap_or(true)` — a query that could not run reported the object as
/// PRESENT, so a probe refused by permissions answered "the schema is fine". A
/// check that cannot fail is not a check.
///
/// **Two paths, because two kinds of object.** Everything in `public` is read
/// straight from `pg_catalog` by the connecting role and named when it is
/// missing — that is what makes the refusal actionable. Everything in `audit`
/// is answered by [`AUDIT_CHECK_FUNCTION`], because the application role may
/// not look into that schema at all and asking it to would mean granting the
/// access the trail exists to withhold.
pub async fn report_missing_schema(pool: &Pool<Postgres>) -> Result<Vec<String>> {
    let present: std::collections::HashSet<String> = inventory(pool, &[RUNTIME_SCHEMA])
        .await?
        .into_iter()
        .collect();

    // A table that is absent altogether is reported once by name, not once per
    // column, per index and per constraint — the message is read by a person
    // deciding which migration to run.
    let tables_present: std::collections::HashSet<&str> = present
        .iter()
        .filter_map(|l| l.strip_prefix("column "))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter_map(|q| q.rsplit_once('.').map(|(table, _)| table))
        .collect();

    let mut missing_tables: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut missing_objects: Vec<String> = Vec::new();

    for line in schema_contract() {
        if !line_is_in(line, RUNTIME_SCHEMA) {
            continue;
        }
        if let Some(table) = line
            .strip_prefix("column ")
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|q| q.rsplit_once('.').map(|(table, _)| table.to_string()))
        {
            if !tables_present.contains(table.as_str()) {
                if seen.insert(table.clone()) {
                    missing_tables.push(table);
                }
                continue;
            }
        }
        if !present.contains(line) {
            missing_objects.push(line.to_string());
        }
    }

    // Anything belonging to a table that is wholly absent has already been said
    // by naming the table.
    missing_objects.retain(|line| !seen.iter().any(|table| line.contains(table.as_str())));

    missing_tables.sort();
    missing_objects.sort();
    missing_tables.extend(missing_objects);

    // **The checker is checked before it is believed.** Its stamp says which
    // contract it was built for; it says nothing about what the body does. A
    // `CREATE OR REPLACE` that keeps the comment, the SECURITY DEFINER mode and
    // the pinned `search_path` — all three of which the contract line records —
    // and replaces the body with `RETURN true` passed every check there was,
    // while `audit` went unverified. Measured on 2026-09-19: an audit index
    // dropped, the body replaced, the stamp preserved, and the contract line
    // came back unchanged.
    //
    // So the body is compared first, and its answer is not read at all when it
    // is not the body this build generates. A checker that has been replaced is
    // a checker whose `true` means nothing.
    if let Some(problem) = audit_check_definition_problem(pool).await? {
        missing_tables.push(problem);
        return Ok(missing_tables);
    }

    match audit_schema_ok(pool).await? {
        AuditSchemaVerdict::Ok => {}
        AuditSchemaVerdict::Behind => missing_tables.push(format!(
            "the {PROTECTED_SCHEMA} schema does not match this build ({AUDIT_CHECK_FUNCTION}() \
             answered false; the application role may not look into it, so it cannot say which \
             object — run `sawabona db migrate` as the schema owner, which reports each one)"
        )),
        AuditSchemaVerdict::Uninstalled => missing_tables.push(format!(
            "{AUDIT_CHECK_FUNCTION}() (the check that answers for the {PROTECTED_SCHEMA} schema, \
             which the application role may not read directly)"
        )),
    }

    Ok(missing_tables)
}

/// Is the checker in the database the one this build generates?
///
/// `Some(problem)` names what differs, in a sentence an operator can act on.
/// `None` means the definition is this build's, and only then is its boolean
/// worth reading.
///
/// **The body, not the stamp.** Everything a contract line can hold about a
/// function — who it runs as, its pinned `search_path`, its comment — is
/// something a replacement can reproduce in one statement. What it cannot
/// reproduce is the executable text, which is compared here against the string
/// `audit_check_body()` generates. `prosrc` is stored verbatim by PostgreSQL,
/// so the comparison is exact and needs nothing created or rendered.
///
/// A missing function is NOT reported here: that is the `Uninstalled` verdict,
/// which names it and points at the migration.
async fn audit_check_definition_problem(pool: &Pool<Postgres>) -> Result<Option<String>> {
    let found: Option<(String, bool, Option<Vec<String>>)> = sqlx::query_as(
        "SELECT p.prosrc, p.prosecdef, p.proconfig \
         FROM pg_proc p \
         JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'public' AND p.proname = 'sawabona_audit_schema_ok' \
           AND p.pronargs = 0",
    )
    .fetch_optional(pool)
    .await?;

    let Some((prosrc, prosecdef, proconfig)) = found else {
        // Absent. `audit_schema_ok` reports that one, by name.
        return Ok(None);
    };

    if !prosecdef {
        return Ok(Some(format!(
            "{AUDIT_CHECK_FUNCTION}() is no longer SECURITY DEFINER, so it looks with the \
             caller's eyes and cannot see the {PROTECTED_SCHEMA} schema at all"
        )));
    }
    let config = proconfig.unwrap_or_default().join(" ");
    if config != "search_path=pg_catalog, pg_temp" {
        return Ok(Some(format!(
            "{AUDIT_CHECK_FUNCTION}() has search_path {config:?}, not the pinned \
             \"search_path=pg_catalog, pg_temp\" — an unpinned definer function resolves \
             names the caller can choose"
        )));
    }
    if prosrc != audit_check_body() {
        return Ok(Some(format!(
            "{AUDIT_CHECK_FUNCTION}() is not the checker this build generates (its body \
             digests {}, expected {}). Its answer is not read: a checker that has been \
             replaced can return true for a schema nobody verified. Run `sawabona db \
             migrate` as the schema owner to reinstall it",
            short_digest(&prosrc),
            short_digest(&audit_check_body()),
        )));
    }
    Ok(None)
}

/// Sixteen hex characters of SHA-256 — enough to tell two bodies apart in a log
/// line, and short enough to read out.
fn short_digest(text: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

/// What the protected-schema check said.
enum AuditSchemaVerdict {
    Ok,
    Behind,
    /// The function itself is not there — a database migrated before it existed.
    Uninstalled,
}

/// Ask the definer function, and tell "absent" apart from "false".
///
/// A missing function is a schema that is behind in its own right, and saying
/// so by name is what points at the migration. Only `undefined_function` is
/// read that way: any other database error is a probe that could not run, and
/// that propagates rather than being turned into an answer.
async fn audit_schema_ok(pool: &Pool<Postgres>) -> Result<AuditSchemaVerdict> {
    match sqlx::query_scalar::<_, bool>(&format!("SELECT {AUDIT_CHECK_FUNCTION}()"))
        .fetch_one(pool)
        .await
    {
        Ok(true) => Ok(AuditSchemaVerdict::Ok),
        Ok(false) => Ok(AuditSchemaVerdict::Behind),
        Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("42883") => {
            Ok(AuditSchemaVerdict::Uninstalled)
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn run_migrations(pool: &Pool<Postgres>) -> Result<()> {
    use sqlx::{ConnectOptions, Connection};

    // **The lock gets its own connection, not one of the pool's.**
    //
    // Taking a pooled connection and then running the migrations on the same
    // pool needs two slots at once. A deployment configured with one — and a
    // migration step is exactly where a single connection is reasonable — waits
    // for a slot the lock holder is never going to give back, and fails on the
    // acquisition timeout with nothing to say why.
    let options = pool.connect_options().as_ref().clone();
    let mut lock = options.connect().await?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(&mut lock)
        .await?;

    let outcome = migrate(pool).await;

    // Released explicitly, and the connection closed either way. It is this
    // process's own, so closing it releases anything still held — which is what
    // makes an unlock that fails harmless rather than a lock nobody can clear.
    let unlocked = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK_KEY)
        .execute(&mut lock)
        .await;
    if let Err(e) = unlocked {
        warn!(
            "Could not release the migration lock: {} — closing the session",
            e
        );
    }
    if let Err(e) = lock.close().await {
        warn!("Could not close the migration lock session: {}", e);
    }
    outcome
}

async fn migrate(pool: &Pool<Postgres>) -> Result<()> {
    info!("Running database migrations");

    // Every statement below used to sit in this one body: 2840 lines and 199
    // queries, the widest function in the engine by an order of magnitude.
    //
    // The split is BY ORDER, never by topic that reorders anything. A DDL
    // sequence is only correct in the sequence it was written in — a column is
    // added before it is indexed, a table renamed before the rename is relied
    // on — so each group below is a contiguous run of the original, called in
    // the original order. Nothing is shared between them: the three local
    // bindings the body had each stayed inside one group.
    //
    // Adding a migration means appending to the LAST group, or adding a new
    // group after it. Never inserting into an earlier one.
    migrate_core_and_provider_tables(pool).await?;
    migrate_webhooks_quota_and_sessions(pool).await?;
    migrate_licence_keys_and_seats(pool).await?;
    migrate_key_hashing_and_plan_metadata(pool).await?;
    migrate_catalog_slug_and_webhook_state(pool).await?;
    migrate_pricing_and_payment_linkage(pool).await?;
    migrate_product_ownership_and_price_shape(pool).await?;
    migrate_audit_branding_and_checkout(pool).await?;
    migrate_checkout_repair_and_refunds(pool).await?;
    migrate_provider_accounts_and_offers(pool).await?;
    migrate_legacy_account_scope(pool).await?;
    migrate_adversarial_boundaries(pool).await?;
    drop_retired_sessions_table(pool).await?;
    add_numeric_invariants(pool).await?;
    add_callback_confirmation(pool).await?;
    add_usage_rights(pool).await?;
    add_usage_right_purchases(pool).await?;
    add_store_intake(pool).await?;
    rekey_usage_right_linkage(pool).await?;
    add_payment_reversals(pool).await?;
    add_renewal_funding(pool).await?;
    restore_lost_foreign_keys(pool).await?;
    install_audit_identity_redaction(pool).await?;
    add_license_scope(pool).await?;
    add_license_metadata_and_quantity(pool).await?;
    add_product_packages(pool).await?;
    unify_provider_price_mappings(pool).await?;
    add_provider_customers(pool).await?;
    install_audit_log_purge(pool).await?;

    // ── The check that answers for the audit schema ─────────────────────
    //
    // Last, because it states what everything above has built. The application
    // role may not look into `audit` — that is the whole point of the trail —
    // so the boot probe asks this instead of reading the schema itself. See
    // `install_audit_schema_check`.
    install_audit_schema_check(pool).await?;

    info!("Database migrations completed successfully");
    Ok(())
}

/// The one DELETE the audit log allows: rows past the retention window.
///
/// `license_audit_log` is written and never rewritten — the application role
/// has INSERT and SELECT on it and nothing else (`scripts/sql/01_app_role.sql`),
/// so covering one's tracks is not an ordinary DELETE. The retention sweep was
/// an ordinary DELETE, so in production it was refused every six hours with
/// `permission denied for table license_audit_log` and nothing was ever pruned.
/// The same conflict, and the same answer, as `sawabona_redact_audit_identity`
/// (2026-10-06).
///
/// Owned by the migration role, which owns the table, and run as its owner.
/// What it may do is fixed here, not by the caller:
///
/// * **never a row younger than 90 days**, whatever cutoff it is handed — the
///   effective cutoff is the EARLIER of the two, so a misconfigured one-day
///   retention, or a caller that is not the sweep, cannot empty the trail;
/// * **a NULL cutoff deletes nothing** — "no window" means keep everything,
///   which is what a retention of 0 means to the engine;
/// * **at most `max_rows` rows per call**, capped at 100 000; a NULL or
///   non-positive count deletes nothing. The sweep calls it in batches.
///
/// `search_path` is pinned to `pg_catalog, pg_temp` and every name in the body
/// is schema-qualified: a SECURITY DEFINER function must not resolve a name
/// through anything the caller could create.
///
/// The application role is granted EXECUTE by `scripts/sql/01_app_role.sql`,
/// beside the REVOKE it is the exception to.
async fn install_audit_log_purge(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION public.sawabona_purge_audit_log(cutoff TIMESTAMPTZ, max_rows INTEGER)
        RETURNS BIGINT
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
        AS $fn$
        DECLARE
            effective TIMESTAMPTZ;
            purged BIGINT;
        BEGIN
            IF cutoff IS NULL OR max_rows IS NULL OR max_rows <= 0 THEN
                RETURN 0;
            END IF;
            -- LEAST is SQL syntax, not a function: no search_path reaches it.
            effective := LEAST(
                cutoff,
                pg_catalog.now() - pg_catalog.make_interval(days => 90)
            );
            DELETE FROM public.license_audit_log
             WHERE id IN (
                SELECT a.id FROM public.license_audit_log a
                 WHERE a.occurred_at < effective
                 LIMIT LEAST(max_rows, 100000)
             );
            GET DIAGNOSTICS purged = ROW_COUNT;
            RETURN purged;
        END
        $fn$
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "REVOKE ALL ON FUNCTION public.sawabona_purge_audit_log(TIMESTAMPTZ, INTEGER) FROM PUBLIC",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// The provider customer a buyer's recurring checkouts are opened for, per
/// collecting account.
///
/// **Why.** Mollie's subscription is charged against a mandate, and a mandate
/// belongs to a customer the engine creates. Created afresh per checkout, a
/// buyer who subscribed twice — two products, or again after cancelling —
/// became two customers with a mandate each, and Mollie offers no lookup of a
/// customer by email to find the first one. So the engine remembers it.
///
/// **No email is stored**: the engine keeps no customer data. The key is a
/// SHA-256 of the normalised address, which answers "the same buyer again?"
/// and nothing else.
async fn add_provider_customers(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS provider_customers (
            provider VARCHAR(50) NOT NULL,
            provider_account VARCHAR(128) NOT NULL,
            buyer_digest CHAR(64) NOT NULL,
            customer_ref TEXT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (provider, provider_account, buyer_digest)
        )",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// One mapping table for every payment provider, instead of one table each.
///
/// **Why this exists.** A price was mapped in `stripe_product_mappings`,
/// `paddle_product_mappings`, and four more — each with its own column name for
/// the same thing (`stripe_price_id`, `paddle_plan_id`, …). Nothing read them
/// directly; `provider_mapping_table()` turned a provider slug into a table and
/// a column and built the SQL by interpolation. It worked, and it still meant a
/// provider was a schema decision: adding a seventh needed a migration, an
/// entry in two constant lists, and a new branch in that lookup. Ten separate
/// loops over the six tables had already accumulated above, one per column ever
/// added to a mapping.
///
/// The provider is DATA now: a `provider` column, and one `price_id` whatever
/// the provider calls it. Adding a provider is a row, not a release.
///
/// **The six tables are not dropped here.** They are copied out of and then
/// left alone, unread. A mapping is what makes a paid checkout resolve to a
/// plan, so the rollback for this change has to be "deploy the previous image"
/// — which only works while the old rows are still there. A later revision
/// drops them, once production has proved the new table.
async fn unify_provider_price_mappings(pool: &Pool<Postgres>) -> Result<()> {
    // `plan_id` and `offer_product_id` carry no FK to `plans`/`products`, for
    // the same reason the six tables carry none: an ADD-COLUMN-with-FK takes a
    // cross-table AccessExclusiveLock that deadlocks under a concurrent
    // migration. Integrity is enforced in code, which fails closed on a
    // missing or inactive plan.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS provider_price_mappings (
            id UUID PRIMARY KEY,
            provider VARCHAR(32) NOT NULL,
            price_id VARCHAR(255) NOT NULL,
            product_id UUID NOT NULL REFERENCES products(id),
            offer_product_id UUID NOT NULL,
            plan_id UUID,
            provider_account VARCHAR(128) NOT NULL DEFAULT '@owner',
            billing_interval VARCHAR(16),
            one_off BOOLEAN NOT NULL DEFAULT FALSE,
            duration_days INTEGER,
            amount_minor BIGINT,
            currency VARCHAR(8),
            is_current BOOLEAN NOT NULL DEFAULT TRUE,
            superseded_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;

    for (index, columns) in [
        ("idx_provider_price_mappings_product", "product_id"),
        ("idx_provider_price_mappings_offer", "offer_product_id"),
        (
            "idx_provider_price_mappings_lookup",
            "provider, provider_account, price_id",
        ),
        (
            "idx_provider_price_mappings_plan",
            "plan_id, billing_interval, one_off",
        ),
    ] {
        sqlx::query(&format!(
            "CREATE INDEX IF NOT EXISTS {index} ON provider_price_mappings ({columns})"
        ))
        .execute(pool)
        .await?;
    }

    // Idempotent, because this runs on every boot: `ON CONFLICT (id)` keeps the
    // row already copied rather than overwriting it with a stale source row.
    // Once the code writes here only, the six tables stop changing and this
    // copies nothing.
    for (table, id_col, provider) in PROVIDER_MAPPING_TABLES {
        sqlx::query(&format!(
            "INSERT INTO provider_price_mappings ( \
                 id, provider, price_id, product_id, offer_product_id, plan_id, \
                 provider_account, billing_interval, one_off, duration_days, \
                 amount_minor, currency, is_current, superseded_at, created_at) \
             SELECT id, '{provider}', {id_col}, product_id, offer_product_id, plan_id, \
                    provider_account, billing_interval, one_off, duration_days, \
                    amount_minor, currency, is_current, superseded_at, created_at \
               FROM {table} \
             ON CONFLICT (id) DO NOTHING"
        ))
        .execute(pool)
        .await?;
    }

    // ── The two rules, and one of them was Stripe's alone ───────────────
    //
    // The arbiter `ON CONFLICT DO NOTHING` needs, and which every one of the
    // six tables carried: one row per price, per product, per account.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_provider_price_mappings_price_unique \
           ON provider_price_mappings (provider, price_id, product_id, provider_account)",
    )
    .execute(pool)
    .await?;

    // **"At most one CURRENT price per plan, per cadence" existed on
    // `stripe_product_mappings` only.** The other five could hold two current
    // rows for one plan at one cadence, and a checkout then resolved to
    // whichever the planner returned first — the kind of defect that shows up
    // as one customer in ten charged the wrong amount. One table makes the rule
    // one rule.
    //
    // Duplicates are demoted before the index is built, newest kept, because a
    // UNIQUE index that cannot be created fails the whole boot. `ctid` breaks
    // the tie when two rows were written in the same instant: an arbitrary but
    // stable choice, where leaving both would leave the ambiguity.
    sqlx::query(
        "UPDATE provider_price_mappings SET is_current = FALSE, superseded_at = NOW() \
          WHERE is_current AND plan_id IS NOT NULL AND ctid IN ( \
            SELECT ctid FROM ( \
              SELECT ctid, ROW_NUMBER() OVER ( \
                       PARTITION BY provider, provider_account, offer_product_id, plan_id, \
                                    COALESCE(billing_interval, ''), one_off, \
                                    COALESCE(duration_days, 0) \
                       ORDER BY created_at DESC, ctid DESC) AS rank \
                FROM provider_price_mappings \
               WHERE is_current AND plan_id IS NOT NULL) ranked \
             WHERE rank > 1)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_provider_price_mappings_current \
           ON provider_price_mappings \
              (provider, provider_account, offer_product_id, plan_id, \
               COALESCE(billing_interval, ''), one_off, COALESCE(duration_days, 0)) \
         WHERE is_current AND plan_id IS NOT NULL",
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// What of its product a licence covers, in the vendor's words.
///
/// Empty by default, which means the whole product: every licence that exists
/// keeps covering exactly what it covered yesterday. See `License::scope`.
async fn add_license_scope(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "ALTER TABLE licenses ADD COLUMN IF NOT EXISTS scope TEXT[] NOT NULL DEFAULT '{}'::text[]",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// The distributions a product's licences may install from the package index.
///
/// Empty by default: a product sells no package until one is written here.
/// See `Product::packages`.
async fn add_product_packages(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "ALTER TABLE products ADD COLUMN IF NOT EXISTS packages TEXT[] NOT NULL DEFAULT '{}'::text[]",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Facts about a licence in the vendor's words, and how many units it sold.
///
/// Empty and absent by default: every licence that exists reads as before.
/// See `License::metadata` and `License::quantity`.
async fn add_license_metadata_and_quantity(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "ALTER TABLE licenses ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb",
    )
    .execute(pool)
    .await?;
    sqlx::query("ALTER TABLE licenses ADD COLUMN IF NOT EXISTS quantity INTEGER")
        .execute(pool)
        .await?;
    sqlx::query(
        "DO $$ BEGIN \
           ALTER TABLE licenses ADD CONSTRAINT licenses_quantity_positive \
             CHECK (quantity IS NULL OR quantity >= 1); \
         EXCEPTION WHEN duplicate_object THEN NULL; END $$",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// The one statement allowed to rewrite the audit log: blanking who it was.
///
/// `license_audit_log` is written and never rewritten — the application role
/// has INSERT and SELECT and nothing else, so covering one's tracks is not an
/// ordinary UPDATE. The hourly sweep that blanks an entry's IP address and
/// user agent after the retention window was an ordinary UPDATE, so since the
/// role was narrowed (2026-08-03) it has been refused every hour with
/// `permission denied for table license_audit_log`, and no address in the
/// audit log was ever erased in production. The log said so, once an hour.
///
/// This function is owned by the migration role, which owns the table, and
/// runs as its owner. It blanks exactly two columns on rows older than the
/// cutoff and nothing else: not the fact, not the time, not the licence. The
/// application role is granted EXECUTE on it by `scripts/sql/01_app_role.sql`,
/// beside the REVOKE it is the exception to.
async fn install_audit_identity_redaction(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION public.sawabona_redact_audit_identity(cutoff TIMESTAMPTZ)
        RETURNS BIGINT
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp
        AS $fn$
        DECLARE
            blanked BIGINT;
        BEGIN
            IF cutoff IS NULL THEN
                RAISE EXCEPTION 'cutoff is required';
            END IF;
            UPDATE license_audit_log
               SET ip_address = NULL, user_agent = NULL
             WHERE (ip_address IS NOT NULL OR user_agent IS NOT NULL)
               AND occurred_at < cutoff;
            GET DIAGNOSTICS blanked = ROW_COUNT;
            RETURN blanked;
        END
        $fn$
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "REVOKE ALL ON FUNCTION public.sawabona_redact_audit_identity(TIMESTAMPTZ) FROM PUBLIC",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Foreign keys a long-lived database lost, put back where they are missing.
///
/// Each of these is declared inline in its table's `CREATE TABLE IF NOT
/// EXISTS`, so it exists only where that statement built the table. Production
/// (checked 2026-10-06) had the tables and not one of the keys — the referenced
/// tables had been rebuilt by hand at some point — and no migration ever added
/// them back. The boot probe then refused every build, because the contract
/// lists them, and `db migrate` could not help.
///
/// A key is added only when no constraint of that name exists, so this is a
/// no-op on every database the inline declarations built. Rows that would
/// break the key are dealt with first, by what the key itself says:
///
/// * `ON DELETE CASCADE` — the row belongs to its parent and would have gone
///   with it, so an orphan is deleted, and counted in the log;
/// * no action — the row (a payment mapping, an endpoint) is not this
///   migration's to throw away, so an orphan stops the migration with the
///   table, the column and the count, for an operator to decide.
async fn restore_lost_foreign_keys(pool: &Pool<Postgres>) -> Result<()> {
    // (table, constraint, column, referenced table, cascades)
    const KEYS: &[(&str, &str, &str, &str, bool)] = &[
        (
            "flutterwave_product_mappings",
            "flutterwave_product_mappings_product_id_fkey",
            "product_id",
            "products",
            false,
        ),
        (
            "license_purchases",
            "license_purchases_license_id_fkey",
            "license_id",
            "licenses",
            true,
        ),
        (
            "license_subscriptions",
            "license_subscriptions_license_id_fkey",
            "license_id",
            "licenses",
            true,
        ),
        (
            "mollie_product_mappings",
            "mollie_product_mappings_product_id_fkey",
            "product_id",
            "products",
            false,
        ),
        (
            "paddle_product_mappings",
            "paddle_product_mappings_product_id_fkey",
            "product_id",
            "products",
            false,
        ),
        (
            "pending_license_keys",
            "pending_license_keys_license_id_fkey",
            "license_id",
            "licenses",
            true,
        ),
        (
            "plan_revisions",
            "plan_revisions_plan_id_fkey",
            "plan_id",
            "plans",
            true,
        ),
        (
            "product_plan_schemas",
            "product_plan_schemas_product_id_fkey",
            "product_id",
            "products",
            true,
        ),
        (
            "quota_consumption_events",
            "quota_consumption_events_license_id_fkey",
            "license_id",
            "licenses",
            true,
        ),
        (
            "quota_consumption_events",
            "quota_consumption_events_plan_id_fkey",
            "plan_id",
            "plans",
            false,
        ),
        (
            "stripe_product_mappings",
            "stripe_product_mappings_product_id_fkey",
            "product_id",
            "products",
            false,
        ),
        (
            "unattributed_licenses",
            "unattributed_licenses_license_id_fkey",
            "license_id",
            "licenses",
            true,
        ),
        (
            "webhook_endpoints",
            "webhook_endpoints_product_id_fkey",
            "product_id",
            "products",
            false,
        ),
    ];

    for &(table, name, column, parent, cascades) in KEYS {
        let present: bool = sqlx::query_scalar(
            "SELECT to_regclass($1) IS NULL
                 OR EXISTS (SELECT 1 FROM pg_constraint
                            WHERE conrelid = to_regclass($1) AND conname = $2)",
        )
        .bind(format!("public.{table}"))
        .bind(name)
        .fetch_one(pool)
        .await?;
        if present {
            continue;
        }

        let orphans = format!(
            "FROM {table} c WHERE c.{column} IS NOT NULL \
             AND NOT EXISTS (SELECT 1 FROM {parent} p WHERE p.id = c.{column})"
        );
        if cascades {
            let deleted = sqlx::query(&format!("DELETE {orphans}"))
                .execute(pool)
                .await?
                .rows_affected();
            if deleted > 0 {
                warn!(
                    "Deleted {} row(s) of {} whose {} names no {} — the cascade \
                     {} declares would have removed them",
                    deleted, table, column, parent, name
                );
            }
        } else {
            let count: i64 = sqlx::query_scalar(&format!("SELECT count(*) {orphans}"))
                .fetch_one(pool)
                .await?;
            if count > 0 {
                return Err(crate::error::Error::ConfigError(format!(
                    "{count} row(s) of {table} name a {column} absent from {parent}, so \
                     {name} cannot be restored. They are not this migration's to delete: \
                     fix or remove them, then migrate again."
                )));
            }
        }

        let on_delete = if cascades { " ON DELETE CASCADE" } else { "" };
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD CONSTRAINT {name} \
             FOREIGN KEY ({column}) REFERENCES {parent}(id){on_delete}"
        ))
        .execute(pool)
        .await?;
        info!("Restored foreign key {} on {}", name, table);
    }
    Ok(())
}

/// Where an operator's confirmation of a hand-configured callback is kept.
///
/// pawaPay's callback URL and its signed-callback switch are set in its
/// dashboard and cannot be read back, so an account is enabled only once an
/// operator has confirmed both — and the URL they confirmed is stored, so a
/// later change of the engine's address makes the confirmation stale instead
/// of silently true.
async fn add_callback_confirmation(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query("ALTER TABLE pawapay_config ADD COLUMN IF NOT EXISTS callback_confirmed_url TEXT")
        .execute(pool)
        .await?;
    Ok(())
}

/// What a product delivers, and where a right with no key is kept.
///
/// Until now every product minted a licence key: the catalogue demands a short
/// code for the key before a product can exist at all. A consumer subscription
/// delivers no key — there is nothing to type into a phone — so the product
/// says which of the two it sells, and the right itself is its own row.
///
/// `issues_key` defaults to TRUE, so every product that exists keeps minting
/// exactly what it minted yesterday.
async fn add_usage_rights(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "ALTER TABLE products ADD COLUMN IF NOT EXISTS issues_key BOOLEAN NOT NULL DEFAULT TRUE",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS usage_rights (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR NOT NULL,
            product_id UUID NOT NULL REFERENCES products(id),
            plan_id UUID NOT NULL REFERENCES plans(id),
            status TEXT NOT NULL,
            granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expires_at TIMESTAMPTZ NOT NULL,
            environment VARCHAR NOT NULL,
            provider_account VARCHAR NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )",
    )
    .execute(pool)
    .await?;

    // One right per account, per product, per environment. A renewal restates
    // the period on the row that is already there; without this a year of
    // monthly renewals is twelve rows and the question "may they use it?" has
    // twelve answers.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_usage_rights_holder \
         ON usage_rights (tenant_id, product_id, environment)",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_usage_rights_product ON usage_rights (product_id)")
        .execute(pool)
        .await?;

    // The provider's subscription, kept beside the right the same way it is
    // kept beside a licence: a cancellation names the subscription, never the
    // buyer, so this is the only way back to the right it ends.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS usage_right_subscriptions (
            usage_right_id UUID NOT NULL REFERENCES usage_rights(id) ON DELETE CASCADE,
            provider VARCHAR NOT NULL,
            subscription_ref VARCHAR NOT NULL,
            provider_account VARCHAR NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (provider, subscription_ref)
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_usage_right_subs_right \
         ON usage_right_subscriptions (usage_right_id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Which PAYMENT bought a usage right.
///
/// The subscription linkage answers "what stopped paying"; this answers "what
/// money went back". A refund or a chargeback names the original payment and
/// nothing else, so without this row a reversed purchase could reach the
/// licences it minted and never the right it granted — money returned and
/// access kept.
///
/// Written for every right, subscribed or not: a prepaid period has no
/// subscription at all, and those were exactly the sales that left no trace.
async fn add_usage_right_purchases(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS usage_right_purchases (
            usage_right_id UUID NOT NULL REFERENCES usage_rights(id) ON DELETE CASCADE,
            provider VARCHAR NOT NULL,
            purchase_ref VARCHAR NOT NULL,
            provider_account VARCHAR NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (provider, purchase_ref)
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_usage_right_purchases_right \
         ON usage_right_purchases (usage_right_id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Where an app-store purchase lands.
///
/// The six payment providers all answer the same shape: the engine opens a
/// checkout, the customer pays, a webhook says so. A store inverts it — the
/// APP makes the purchase, on a platform that will not let anyone else take
/// the money, and the server's job is to verify the claim and record what it
/// bought. So a store gets its own mapping and its own linkage rather than
/// being squeezed into a provider's.
///
/// `store_product_mappings` is the same idea as a price mapping: only we know
/// that `com.lottassist.premium.monthly` at Apple buys the premium plan of
/// this product for a month. `usage_right_store_purchases` holds the store's
/// STABLE subscription identity — Apple's original transaction id, Google's
/// purchase token, Huawei's subscription id — because that is the only thing
/// a renewal or a cancellation carries back.
/// One link per (account, reference, right) on the usage-right linkage tables.
///
/// Both were keyed on `(provider, reference)` alone, and the write replaced
/// the right on conflict. Two things that key cannot hold: a bundle, which
/// grants one right per product from ONE payment and ONE subscription — the
/// second link overwrote the first, so a cancellation ended one right of two
/// — and two collecting accounts holding the same reference, which a provider
/// issues per account, so one ISV's link overwrote another's. The licence
/// tables already said it: one payment can fund more than one grant, and the
/// lookup is not unique.
///
/// Rewritten in place, once: a key with the right four columns is left alone.
/// Links already overwritten are not reinvented here — nothing in the table
/// says which right was lost — and the tables are three weeks old; an
/// operator reads `usage_rights` against the provider's subscription list
/// for anything sold as a bundle before this ran.
async fn rekey_usage_right_linkage(pool: &Pool<Postgres>) -> Result<()> {
    for (table, reference) in [
        ("usage_right_subscriptions", "subscription_ref"),
        ("usage_right_purchases", "purchase_ref"),
    ] {
        sqlx::query(&format!(
            "DO $$ BEGIN \
               IF (SELECT COUNT(*) FROM information_schema.key_column_usage \
                    WHERE table_schema = 'public' AND table_name = '{table}' \
                      AND constraint_name = '{table}_pkey') < 4 THEN \
                 ALTER TABLE {table} DROP CONSTRAINT {table}_pkey; \
                 ALTER TABLE {table} ADD CONSTRAINT {table}_pkey \
                   PRIMARY KEY (provider, provider_account, {reference}, usage_right_id); \
               END IF; \
             END $$"
        ))
        .execute(pool)
        .await?;
    }
    Ok(())
}

/// Payments that were reversed, by identity, whether or not they delivered.
///
/// A refund or a chargeback names the payment it reverses and nothing else.
/// When that payment had delivered nothing yet — its mapping was missing and
/// the provider was still retrying, or the delivery was simply behind the
/// reversal in the queue — the reversal found nothing to undo and was
/// acknowledged, and the delivery then minted a licence for money already
/// returned. This table is the memory the delivery checks, under the
/// payment's advisory lock, before it writes anything. One row per payment on
/// its collecting account; a later purchase under another reference is
/// another payment.
async fn add_payment_reversals(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS payment_reversals (
            provider VARCHAR(50) NOT NULL,
            provider_account VARCHAR(128) NOT NULL,
            purchase_ref TEXT NOT NULL,
            kind VARCHAR(20) NOT NULL,
            event_id TEXT NOT NULL,
            recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (provider, provider_account, purchase_ref)
        )",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// What a renewal needs to be undone, and what a plan change needs to be sized.
///
/// **`license_subscriptions.seats`** — how many seats the subscription pays
/// for, as the last payment stated it. The activation ceiling is DERIVED from
/// it (seats x the plan's machines per seat), and a plan change that arrives
/// on an invoice stating no quantity — every provider but Stripe and Paddle —
/// used to recompute the ceiling from one seat, shrinking a ten-seat team to
/// one. The count is kept beside the link so the ceiling can be recomputed from
/// what was bought rather than from a default. NULL on a link written before
/// this column existed; the renewal path then leaves the ceiling alone rather
/// than read a count off a plan's allowance an operator can edit.
///
/// **`payment_terms`** — what each payment did to each grant: the terms it
/// found and the terms it left (paid-through date, plan, seats, ceiling). A
/// reversal names the payment and nothing else, and a renewal's payment is
/// linked nowhere: `license_purchases` holds the FIRST payment only (one row
/// per licence), so a refunded twelfth invoice found nothing to undo and the
/// month it paid for stayed granted. The reversal finds its rows here and puts
/// each grant on the terms the payments still standing owe it — the furthest
/// unreversed date, and the plan and seats of the payment that reaches it —
/// so two renewals refunded in either order, a refunded upgrade that extended
/// nothing, and a shorter period nobody refunded all come out right. One row
/// per grant per payment, copied onto a replacement with the rest of the
/// funding.
///
/// **Every** payment writes its row, the one that delivered the grant
/// included (`created_grant`), and a prepaid purchase writes one with no
/// subscription. A usage right is one row per account and product, extended
/// by whatever pays for it — a renewal of one subscription, a prepaid period,
/// a second subscription — and a refund of one of them must leave what the
/// others paid for. Only a ledger of every contribution can say what that is;
/// a baseline read off the first renewal cannot tell a period the delivery
/// paid for from one a later purchase did.
async fn add_renewal_funding(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query("ALTER TABLE license_subscriptions ADD COLUMN IF NOT EXISTS seats INTEGER")
        .execute(pool)
        .await?;
    // An unreleased build kept a narrower table under this name — the expiry
    // a renewal moved and nothing else. It reached no deployment; a database
    // that ran that build is brought to the released shape.
    sqlx::query("DROP TABLE IF EXISTS renewal_payments")
        .execute(pool)
        .await?;
    // What each payment did to each grant: the terms it found and the terms
    // it left. A reversal of that payment takes back what IT bought and
    // recomputes the rest from the payments still standing — the model
    // `store_paid_transactions` keeps for the app stores, for the providers.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS payment_terms (
            provider VARCHAR(50) NOT NULL,
            provider_account VARCHAR(128) NOT NULL,
            purchase_ref TEXT NOT NULL,
            subscription_ref TEXT,
            grant_kind VARCHAR(10) NOT NULL,
            grant_id UUID NOT NULL,
            created_grant BOOLEAN NOT NULL DEFAULT FALSE,
            expires_before TIMESTAMPTZ NOT NULL,
            expires_after TIMESTAMPTZ NOT NULL,
            plan_before UUID,
            plan_after UUID,
            seats_before INTEGER,
            seats_after INTEGER,
            max_activations_before INTEGER,
            max_activations_after INTEGER,
            recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (provider, provider_account, purchase_ref, grant_kind, grant_id)
        )",
    )
    .execute(pool)
    .await?;
    // The same unreleased build created this table without the two below: a
    // renewal-only ledger, where every row had a subscription and none had
    // delivered its grant.
    sqlx::query(
        "ALTER TABLE payment_terms \
             ADD COLUMN IF NOT EXISTS created_grant BOOLEAN NOT NULL DEFAULT FALSE",
    )
    .execute(pool)
    .await?;
    sqlx::query("ALTER TABLE payment_terms ALTER COLUMN subscription_ref DROP NOT NULL")
        .execute(pool)
        .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_payment_terms_grant \
             ON payment_terms (grant_kind, grant_id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn add_store_intake(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS store_product_mappings (
            id UUID PRIMARY KEY,
            store VARCHAR NOT NULL,
            store_product_id VARCHAR NOT NULL,
            product_id UUID NOT NULL REFERENCES products(id),
            plan_id UUID NOT NULL REFERENCES plans(id),
            billing_interval VARCHAR,
            duration_days INTEGER,
            is_current BOOLEAN NOT NULL DEFAULT TRUE,
            superseded_at TIMESTAMPTZ,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )",
    )
    .execute(pool)
    .await?;
    // One current mapping per store product. A second one for the same
    // identifier is how a purchase comes to buy two different plans depending
    // on which row is read first.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_store_product_current \
         ON store_product_mappings (store, store_product_id) WHERE is_current",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS usage_right_store_purchases (
            usage_right_id UUID NOT NULL REFERENCES usage_rights(id) ON DELETE CASCADE,
            store VARCHAR NOT NULL,
            subscription_ref VARCHAR NOT NULL,
            store_product_id VARCHAR NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (store, subscription_ref)
        )",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_usage_right_store_right \
         ON usage_right_store_purchases (usage_right_id)",
    )
    .execute(pool)
    .await?;
    Ok(())
}

/// Lower bounds every writer must respect, held by the database itself.
///
/// The API validated these numbers and the command line, the seed and the
/// payment webhook did not, so a negative price or a licence with no possible
/// activation could reach a row. Only lower bounds belong here: the webhook
/// legitimately issues more activations than a hand-issued licence may carry.
///
/// **A deploy must never fail on old data.** Each constraint is added
/// `NOT VALID`, which binds every write from now on without reading existing
/// rows, and is validated only when no existing row breaks it. Otherwise the
/// count is logged and the constraint stays not-validated until an operator
/// corrects those rows; the next migration run validates it.
async fn add_numeric_invariants(pool: &Pool<Postgres>) -> Result<()> {
    const CHECKS: [(&str, &str, &str); 7] = [
        (
            "plans",
            "plans_price_monthly_nonnegative",
            "price_monthly >= 0",
        ),
        (
            "plans",
            "plans_price_annual_nonnegative",
            "price_annual IS NULL OR price_annual >= 0",
        ),
        (
            "plans",
            "plans_max_devices_positive",
            "max_devices IS NULL OR max_devices >= 1",
        ),
        (
            "plans",
            "plans_max_api_calls_nonnegative",
            "max_api_calls IS NULL OR max_api_calls >= 0",
        ),
        (
            "plans",
            "plans_lease_ttl_positive",
            "lease_ttl_secs IS NULL OR lease_ttl_secs >= 1",
        ),
        (
            "licenses",
            "licenses_max_activations_positive",
            "max_activations >= 1",
        ),
        (
            "licenses",
            "licenses_current_activations_nonnegative",
            "current_activations >= 0",
        ),
    ];
    for (table, name, rule) in CHECKS {
        // `format!` is safe: table, name and rule are literals of this module.
        let validated: Option<bool> = sqlx::query_scalar(
            "SELECT convalidated FROM pg_constraint WHERE conname = $1 AND conrelid = $2::regclass",
        )
        .bind(name)
        .bind(table)
        .fetch_optional(pool)
        .await?;
        if validated.is_none() {
            sqlx::query(&format!(
                "ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({rule}) NOT VALID"
            ))
            .execute(pool)
            .await?;
        }
        if validated == Some(true) {
            continue;
        }
        let breaking: i64 =
            sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE NOT ({rule})"))
                .fetch_one(pool)
                .await?;
        if breaking == 0 {
            sqlx::query(&format!("ALTER TABLE {table} VALIDATE CONSTRAINT {name}"))
                .execute(pool)
                .await?;
        } else {
            warn!(
                constraint = name,
                rows = breaking,
                "{breaking} existing row(s) in {table} break `{rule}`; the constraint binds new \
                 writes but stays not-validated until they are corrected"
            );
        }
    }
    Ok(())
}

/// The `sessions` table of a session feature nothing ever used.
///
/// No route, command or job ever created a session: the auth middleware only
/// looked one up, and refused every Bearer token that was not a licence token
/// before it could. The feature is removed; a fresh database never gets the
/// table, and an existing one loses an empty table.
async fn drop_retired_sessions_table(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::query("DROP TABLE IF EXISTS sessions")
        .execute(pool)
        .await?;
    Ok(())
}

/// Products, plans, licences, devices, and one configuration + mapping table per payment provider.
async fn migrate_adversarial_boundaries(pool: &Pool<Postgres>) -> Result<()> {
    sqlx::raw_sql(r#"
        CREATE TABLE IF NOT EXISTS webhook_event_obligations (
            id UUID PRIMARY KEY,
            event_type TEXT NOT NULL,
            product_id UUID NOT NULL,
            tenant_id TEXT NOT NULL,
            payload JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            expanded_at TIMESTAMPTZ
        );
        CREATE INDEX IF NOT EXISTS idx_webhook_obligations_pending
            ON webhook_event_obligations(next_attempt_at) WHERE expanded_at IS NULL;
        ALTER TABLE webhook_event_obligations ADD COLUMN IF NOT EXISTS event_key TEXT;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_obligation_key ON webhook_event_obligations(event_key);
        CREATE TABLE IF NOT EXISTS store_subscription_state (
            store TEXT NOT NULL,
            environment TEXT NOT NULL,
            subscription_ref TEXT NOT NULL,
            last_effective_at TIMESTAMPTZ,
            last_transaction_id TEXT,
            last_purchase_at TIMESTAMPTZ,
            terminal_at TIMESTAMPTZ,
            renewal_disabled BOOLEAN NOT NULL DEFAULT FALSE,
            PRIMARY KEY (store, environment, subscription_ref)
        );
        CREATE TABLE IF NOT EXISTS store_event_history (
            store TEXT NOT NULL,
            environment TEXT NOT NULL,
            subscription_ref TEXT NOT NULL,
            event_id TEXT NOT NULL,
            effective_at TIMESTAMPTZ,
            kind TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            PRIMARY KEY (store, environment, subscription_ref, event_id)
        );
        CREATE TABLE IF NOT EXISTS store_paid_transactions (
            store TEXT NOT NULL,
            environment TEXT NOT NULL,
            subscription_ref TEXT NOT NULL,
            transaction_id TEXT NOT NULL,
            purchased_at TIMESTAMPTZ,
            expires_at TIMESTAMPTZ,
            reversed_at TIMESTAMPTZ,
            PRIMARY KEY (store,environment,subscription_ref,transaction_id),
            FOREIGN KEY (store,environment,subscription_ref)
                REFERENCES store_subscription_state(store,environment,subscription_ref)
        );
        -- Existing histories are unknown, not implicitly fully reconciled.
        -- Fresh subscriptions are explicitly initialized by lifecycle::lock.
        ALTER TABLE store_subscription_state ADD COLUMN IF NOT EXISTS history_reconciled BOOLEAN NOT NULL DEFAULT FALSE;
        ALTER TABLE store_subscription_state ADD COLUMN IF NOT EXISTS history_cutoff_at TIMESTAMPTZ;
        UPDATE store_subscription_state SET history_cutoff_at=NOW()
            WHERE NOT history_reconciled AND history_cutoff_at IS NULL;
        ALTER TABLE store_paid_transactions ADD COLUMN IF NOT EXISTS store_product_id TEXT;
        ALTER TABLE store_paid_transactions ADD COLUMN IF NOT EXISTS product_id UUID REFERENCES products(id);
        ALTER TABLE store_paid_transactions ADD COLUMN IF NOT EXISTS plan_id UUID REFERENCES plans(id);
        ALTER TABLE store_paid_transactions ADD COLUMN IF NOT EXISTS paid_verified BOOLEAN NOT NULL DEFAULT FALSE;

        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS subscription_ref TEXT NOT NULL DEFAULT '';
        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS provider_account TEXT NOT NULL DEFAULT '@unreconciled';
        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT '@unreconciled';
        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS product_id UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000';
        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS scope_key TEXT;
        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS reserved_total BIGINT NOT NULL DEFAULT 0;
        ALTER TABLE metered_usage_reports ADD COLUMN IF NOT EXISTS reserved_settled_total BIGINT NOT NULL DEFAULT 0;
        UPDATE metered_usage_reports SET reserved_total=GREATEST(reserved_total,reported_total),
            reserved_settled_total=GREATEST(reserved_settled_total,settled_total);
        DO $$ BEGIN
            IF EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='metered_usage_reports'::regclass AND contype='p'
                AND pg_get_constraintdef(oid)='PRIMARY KEY (tenant_id, provider, meter, period)') THEN
                ALTER TABLE metered_usage_reports DROP CONSTRAINT metered_usage_reports_pkey;
                ALTER TABLE metered_usage_reports ADD PRIMARY KEY(tenant_id,provider,subscription_ref,provider_account,environment,product_id,meter,period);
            END IF;
        END $$;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_metered_scope_key ON metered_usage_reports(scope_key);
        CREATE TABLE IF NOT EXISTS metered_usage_operations(
            id UUID PRIMARY KEY, sequence BIGSERIAL UNIQUE NOT NULL,
            scope_key TEXT NOT NULL REFERENCES metered_usage_reports(scope_key),
            scope JSONB NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('report','settle')),
            from_total BIGINT NOT NULL CHECK(from_total>=0),
            to_total BIGINT NOT NULL CHECK(to_total>from_total),
            payload JSONB NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','dispatching','applied','ambiguous')),
            lease_token UUID, lease_until TIMESTAMPTZ,
            attempts INTEGER NOT NULL DEFAULT 0, last_error TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), applied_at TIMESTAMPTZ
        );
        CREATE INDEX IF NOT EXISTS idx_metered_operation_scope ON metered_usage_operations(scope_key,sequence) WHERE status<>'applied';
        ALTER TABLE metered_usage_operations ADD COLUMN IF NOT EXISTS resolution JSONB;
        CREATE OR REPLACE FUNCTION protect_metered_operation() RETURNS TRIGGER LANGUAGE plpgsql
            SET search_path=pg_catalog,public AS $$
        BEGIN
            IF NEW.id<>OLD.id OR NEW.sequence<>OLD.sequence OR NEW.scope_key<>OLD.scope_key
                OR NEW.scope<>OLD.scope OR NEW.kind<>OLD.kind OR NEW.from_total<>OLD.from_total
                OR NEW.to_total<>OLD.to_total OR NEW.payload<>OLD.payload OR NEW.created_at<>OLD.created_at THEN
                RAISE EXCEPTION 'outbound usage operation content is immutable';
            END IF;
            RETURN NEW;
        END $$;
        DO $$ BEGIN
            IF NOT EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='metered_usage_operations'::regclass AND tgname='trg_immutable_usage_operation') THEN
                CREATE TRIGGER trg_immutable_usage_operation BEFORE UPDATE ON metered_usage_operations
                    FOR EACH ROW EXECUTE FUNCTION protect_metered_operation();
            END IF;
        END $$;
    "#).execute(pool).await?;
    Ok(())
}

async fn migrate_core_and_provider_tables(pool: &Pool<Postgres>) -> Result<()> {
    // Create products table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS products (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
            name VARCHAR(255) NOT NULL,
            description TEXT,
            slug VARCHAR(255) NOT NULL,
            is_active BOOLEAN NOT NULL DEFAULT true,
            version VARCHAR(50) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create legacy tenant_id index ONLY when the column still exists.
    // The drop-tenant_id migration further down will remove both the
    // column and this index ; once that has run on a given DB, this
    // CREATE INDEX must not re-execute on a non-existent column.
    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'products' AND column_name = 'tenant_id'
            ) THEN
                CREATE INDEX IF NOT EXISTS idx_products_tenant_id
                    ON products(tenant_id);
            END IF;
        END $$;
        "#,
    )
    .execute(pool)
    .await?;

    // Create plans table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS plans (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
            name VARCHAR(255) NOT NULL,
            description TEXT,
            product_id UUID NOT NULL REFERENCES products(id),
            tier TEXT NOT NULL,
            price_monthly BIGINT NOT NULL,
            price_annual BIGINT,
            max_devices INTEGER,
            max_api_calls BIGINT,
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Same guard as for products: only create the legacy index when
    // tenant_id still exists on plans (the drop-tenant_id migration
    // below removes both).
    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'plans' AND column_name = 'tenant_id'
            ) THEN
                CREATE INDEX IF NOT EXISTS idx_plans_tenant_id
                    ON plans(tenant_id);
            END IF;
        END $$;
        "#,
    )
    .execute(pool)
    .await?;

    // Create licenses table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS licenses (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
            key VARCHAR(255) NOT NULL UNIQUE,
            product_id UUID NOT NULL REFERENCES products(id),
            plan_id UUID NOT NULL REFERENCES plans(id),
            status TEXT NOT NULL CHECK (status IN ('active', 'expired', 'suspended', 'revoked', 'pending_activation')),
            issued_at TIMESTAMP WITH TIME ZONE NOT NULL,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            max_activations INTEGER NOT NULL,
            current_activations INTEGER NOT NULL DEFAULT 0,
            environment VARCHAR(16) NOT NULL DEFAULT 'live',
            device_capped BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create index on tenant_id for licenses
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_licenses_tenant_id ON licenses(tenant_id)")
        .execute(pool)
        .await?;

    // Create devices table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS devices (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
            license_id UUID NOT NULL REFERENCES licenses(id),
            name VARCHAR(255) NOT NULL,
            fingerprint VARCHAR(255) NOT NULL,
            device_type VARCHAR(50) NOT NULL,
            os VARCHAR(100),
            os_version VARCHAR(50),
            ip_address VARCHAR(45),
            is_active BOOLEAN NOT NULL DEFAULT true,
            last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create index on tenant_id for devices
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_devices_tenant_id ON devices(tenant_id)")
        .execute(pool)
        .await?;

    // Unique index on (license_id, fingerprint) to prevent duplicate device activations
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_license_fingerprint ON devices(license_id, fingerprint)"
    )
    .execute(pool)
    .await?;

    // Partial index matching the lease reaper's sweep predicate
    // (is_active = true AND last_seen_at < cutoff). Partial on is_active keeps
    // it small — only live seats are indexed — so the periodic sweep is an
    // index range scan instead of a full table scan as `devices` grows.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_devices_active_last_seen ON devices(last_seen_at) WHERE is_active = true"
    )
    .execute(pool)
    .await?;

    // Create Stripe configuration table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS stripe_config (
            id UUID PRIMARY KEY,
            enabled BOOLEAN NOT NULL DEFAULT false,
            secret_key_encrypted TEXT NOT NULL,
            webhook_secret VARCHAR(255),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Drop configuration tables for payment providers that are no longer
    // supported (Adyen / MercadoPago / PagSeguro / Braintree were removed when
    // Sawabona narrowed to providers with a verifiable webhook scheme). Safe:
    // these tables held no production rows.
    for table in [
        "adyen_config",
        "mercadopago_config",
        "pagseguro_config",
        "braintree_config",
        "adyen_product_mappings",
    ] {
        sqlx::query(&format!("DROP TABLE IF EXISTS {} CASCADE", table))
            .execute(pool)
            .await?;
    }

    // Create Paddle configuration table. Schema mirrors
    // `models::payment_integration::PaddleConfig`.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS paddle_config (
            id UUID PRIMARY KEY,
            enabled BOOLEAN NOT NULL DEFAULT false,
            secret_key_encrypted TEXT NOT NULL,
            webhook_secret VARCHAR(255),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create Flutterwave configuration table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS flutterwave_config (
            id UUID PRIMARY KEY,
            enabled BOOLEAN NOT NULL DEFAULT false,
            secret_key_encrypted TEXT NOT NULL,
            webhook_secret VARCHAR(255),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create PayPal configuration table. Schema mirrors
    // `models::payment_integration::PayPalConfig`.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS paypal_config (
            id UUID PRIMARY KEY,
            enabled BOOLEAN NOT NULL DEFAULT false,
            public_key VARCHAR(255),
            secret_key_encrypted TEXT NOT NULL,
            webhook_secret VARCHAR(255),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create Mollie configuration table. Mollie is told its callback URL on
    // every payment rather than learning it from a dashboard, so the column
    // lives here beside the key.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS mollie_config (
            id UUID PRIMARY KEY,
            enabled BOOLEAN NOT NULL DEFAULT false,
            secret_key_encrypted TEXT NOT NULL,
            notification_url VARCHAR(512),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create Stripe product mappings table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS stripe_product_mappings (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            stripe_price_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_stripe_product_mappings_product_id ON stripe_product_mappings(product_id)"
    )
    .execute(pool)
    .await?;

    // Create Paddle product mappings table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS paddle_product_mappings (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            paddle_price_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_paddle_product_mappings_product_id ON paddle_product_mappings(product_id)"
    )
    .execute(pool)
    .await?;

    // Create Mollie product mappings table. The identifier is ours: Mollie has
    // no price object to point at.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS mollie_product_mappings (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            mollie_price_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_mollie_product_mappings_product_id ON mollie_product_mappings(product_id)"
    )
    .execute(pool)
    .await?;

    // Create pawaPay configuration table.
    //
    // No `webhook_secret` column, and not for Mollie's reason. pawaPay DOES
    // sign its callbacks — with its own private key, RFC-9421, so what a
    // receiver needs is pawaPay's PUBLIC key, which its API serves keyed by the
    // same `keyid` the signature header carries. There is nothing secret to
    // hold, nothing to copy by hand, and a rotation on their side breaks
    // nothing here.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS pawapay_config (
            id UUID PRIMARY KEY,
            enabled BOOLEAN NOT NULL DEFAULT false,
            secret_key_encrypted TEXT NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create pawaPay product mappings table. The identifier is ours, as with
    // Mollie: pawaPay has no price object at all — a payment is opened with an
    // amount and a currency. So the row carries the figure (`amount_minor`,
    // `currency`, added by the shared loop below) and this column is the name
    // a gateway holds in its environment to ask for it.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS pawapay_product_mappings (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            pawapay_price_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_pawapay_product_mappings_product_id ON pawapay_product_mappings(product_id)"
    )
    .execute(pool)
    .await?;

    // Create Flutterwave product mappings table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS flutterwave_product_mappings (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            flutterwave_plan_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_flutterwave_product_mappings_product_id ON flutterwave_product_mappings(product_id)"
    )
    .execute(pool)
    .await?;

    // Create PayPal product mappings table. Mirrors the other providers'
    // mapping tables; the reverse lookup (paypal_plan_id → product) drives
    // automatic license issuance from PayPal webhooks.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS paypal_product_mappings (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            paypal_plan_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_paypal_product_mappings_product_id ON paypal_product_mappings(product_id)"
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Incoming webhook logs, quota events, the dead-letter queue, outgoing endpoints and the delivery outbox.
async fn migrate_webhooks_quota_and_sessions(pool: &Pool<Postgres>) -> Result<()> {
    // Create webhook event logs table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS webhook_event_logs (
            id UUID PRIMARY KEY,
            provider VARCHAR(50) NOT NULL,
            event_id VARCHAR(255) NOT NULL,
            event_type VARCHAR(255) NOT NULL,
            subscription_id VARCHAR(255),
            customer_id VARCHAR(255),
            payload JSONB NOT NULL,
            processed BOOLEAN NOT NULL DEFAULT false,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // The lookup index on (provider, event_id) lives further down, scoped to
    // the payment account the event arrived from. Two accounts may hand out the
    // same event id, so `(provider, event_id)` alone is neither unique nor the
    // question anything asks.

    // Create validation_logs — UNLESS it has already been renamed.
    //
    // A migration further down renames this table to `license_audit_log`. A
    // plain `CREATE TABLE IF NOT EXISTS` then resurrects it on the NEXT run:
    // the name is free again, so an empty table appears beside the real one and
    // stays there. Nothing writes to it, and anything still reading the old
    // name reads zero rows and calls that success — which is exactly how the
    // IP-retention sweep came to report a clean run while redacting nothing.
    //
    // `IF NOT EXISTS` answers "is this name taken", and the question is "has
    // this table been created yet, under either of its names".
    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM information_schema.tables
                           WHERE table_schema = 'public'
                             AND table_name = 'license_audit_log') THEN
                CREATE TABLE IF NOT EXISTS validation_logs (
                    id UUID PRIMARY KEY,
                    tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
                    license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
                    is_valid BOOLEAN NOT NULL,
                    validated_at TIMESTAMP WITH TIME ZONE NOT NULL,
                    ip_address VARCHAR(45),
                    user_agent VARCHAR(500),
                    error_message VARCHAR(1000)
                );
                CREATE INDEX IF NOT EXISTS idx_validation_logs_tenant_id
                    ON validation_logs(tenant_id);
                CREATE INDEX IF NOT EXISTS idx_validation_logs_license_id
                    ON validation_logs(license_id);
                CREATE INDEX IF NOT EXISTS idx_validation_logs_validated_at
                    ON validation_logs(validated_at);
            END IF;
        END $$;
        "#,
    )
    .execute(pool)
    .await?;

    // Create quota_consumption_events table
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS quota_consumption_events (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
            license_id UUID NOT NULL REFERENCES licenses(id) ON DELETE CASCADE,
            plan_id UUID NOT NULL REFERENCES plans(id),
            timestamp TIMESTAMP WITH TIME ZONE NOT NULL,
            validation_count INTEGER NOT NULL,
            quota_limit BIGINT,
            quota_remaining BIGINT,
            quota_exceeded BOOLEAN NOT NULL DEFAULT false,
            warning_threshold_reached BOOLEAN NOT NULL DEFAULT false,
            period_start TIMESTAMP WITH TIME ZONE NOT NULL,
            period_end TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Create indexes for quota_consumption_events
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_quota_events_tenant_id ON quota_consumption_events(tenant_id)"
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_quota_events_license_id ON quota_consumption_events(license_id)"
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_quota_events_timestamp ON quota_consumption_events(timestamp)"
    )
    .execute(pool)
    .await?;

    // Create failed_webhook_events table (dead letter queue for webhook processing failures)
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS failed_webhook_events (
            id UUID PRIMARY KEY,
            provider VARCHAR(50) NOT NULL,
            event_id VARCHAR(255),
            payload JSONB NOT NULL,
            error_message TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 1,
            next_retry_at TIMESTAMP WITH TIME ZONE,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_failed_webhook_events_provider ON failed_webhook_events(provider)"
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_failed_webhook_events_next_retry ON failed_webhook_events(next_retry_at) WHERE next_retry_at IS NOT NULL"
    )
    .execute(pool)
    .await?;

    // Outgoing webhooks — customer-configured delivery targets, owned by a
    // product, optionally narrowed to one tenant. `secret_encrypted` holds the
    // HMAC signing secret encrypted at rest (same master key as the other
    // *_encrypted columns); `event_types` empty = subscribe to all events.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS webhook_endpoints (
            id UUID PRIMARY KEY,
            product_id UUID NOT NULL REFERENCES products(id),
            tenant_id VARCHAR(255),
            url TEXT NOT NULL,
            secret_encrypted TEXT NOT NULL,
            event_types TEXT[] NOT NULL DEFAULT '{}',
            is_active BOOLEAN NOT NULL DEFAULT true,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_webhook_endpoints_product ON webhook_endpoints(product_id) WHERE is_active = true"
    )
    .execute(pool)
    .await?;

    // Durable delivery outbox — one row per (endpoint, event). The dispatcher
    // claims `pending` rows whose `next_attempt_at` is due, POSTs the signed
    // payload, and drives each row to `delivered` or `dead`. ON DELETE CASCADE
    // so removing an endpoint drops its outstanding deliveries.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS webhook_deliveries (
            id UUID PRIMARY KEY,
            endpoint_id UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
            event_id UUID NOT NULL,
            event_type TEXT NOT NULL,
            payload JSONB NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at TIMESTAMP WITH TIME ZONE NOT NULL,
            last_error TEXT,
            response_status INTEGER,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL,
            delivered_at TIMESTAMP WITH TIME ZONE
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Partial index matching the dispatcher's poll predicate
    // (status = 'pending' ORDER BY next_attempt_at): only undelivered rows are
    // indexed, so the sweep stays an index range scan as the table grows.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due ON webhook_deliveries(next_attempt_at) WHERE status = 'pending'"
    )
    .execute(pool)
    .await?;

    // Legacy unique index on (tenant_id, slug) — only created when the
    // tenant_id column is still present.  The drop-tenant_id migration
    // below replaces it with a global UNIQUE(slug).
    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'products' AND column_name = 'tenant_id'
            ) THEN
                CREATE UNIQUE INDEX IF NOT EXISTS idx_products_tenant_slug
                    ON products(tenant_id, slug);
            END IF;
        END $$;
        "#,
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Revoked-key tombstones, portal and payment configuration, the licence-key segment, GPV, environments and the device-cap seat model.
async fn migrate_licence_keys_and_seats(pool: &Pool<Postgres>) -> Result<()> {
    // ── Revoked-key tombstone table ──────────────────────────────────────
    // Append-only registry of revoked/rotated-away key strings (stored as
    // SHA-256 hashes). Prevents a revoked key from ever being reissued,
    // even if the original license row is deleted.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS revoked_keys (
            id UUID PRIMARY KEY,
            key_hash VARCHAR(64) NOT NULL,
            original_license_id UUID,
            reason TEXT NOT NULL,
            revoked_at TIMESTAMP WITH TIME ZONE NOT NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_revoked_keys_hash ON revoked_keys(key_hash)",
    )
    .execute(pool)
    .await?;

    // ── Prevent deletion of revoked licenses ─────────────────────────────
    // A DB trigger that blocks DELETE on any license whose status is
    // 'revoked'. This ensures tombstone data is never lost.
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION prevent_revoked_license_delete()
        RETURNS TRIGGER AS $$
        BEGIN
            IF OLD.status = 'revoked' THEN
                RAISE EXCEPTION 'Cannot delete a revoked license (id=%)', OLD.id;
            END IF;
            RETURN OLD;
        END;
        $$ LANGUAGE plpgsql
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_trigger WHERE tgname = 'trg_prevent_revoked_license_delete'
            ) THEN
                CREATE TRIGGER trg_prevent_revoked_license_delete
                    BEFORE DELETE ON licenses
                    FOR EACH ROW
                    EXECUTE FUNCTION prevent_revoked_license_delete();
            END IF;
        END $$
        "#,
    )
    .execute(pool)
    .await?;

    // ── Cached portal configuration, per product ────────────────────────
    // The provider's portal shows what its configuration allows, and the
    // default allows cancelling — so a customer could update their card and
    // read their invoices while the one thing an upgrade needs was missing.
    // A configuration is scoped to one product's prices (one product's customer
    // must not be offered another's tiers), created once and reused; NULL means
    // "not built yet", and it is built on the next portal open.
    sqlx::query(
        "ALTER TABLE products ADD COLUMN IF NOT EXISTS portal_configuration_id VARCHAR(255)",
    )
    .execute(pool)
    .await?;

    // ── One payment configuration per ISV ───────────────────────────────
    // `stripe_config` held exactly one row, read with `LIMIT 1`, so every
    // purchase made through this engine settled into the SAME Stripe account —
    // ours. That is right while we are the only vendor, and wrong the moment an
    // ISV protects their own application with Sawabona: their customers' money
    // would arrive in our account.
    //
    // NULL keeps the existing row meaning "the engine owner's", so nothing
    // changes for a single-vendor deployment; a row with a tenant is that
    // ISV's own account, and their customers pay them directly. No funds ever
    // flow through us, which is also why this needs none of Stripe Connect's
    // onboarding: each ISV brings a Stripe account they already have.
    for table in PROVIDER_CONFIG_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS tenant_id VARCHAR(255)"
        ))
        .execute(pool)
        .await?;
        // One configuration per tenant per provider. The partial index is what
        // keeps the single NULL row unique too — a second owner-level config
        // would be silently picked at random by the old LIMIT 1.
    }

    // ── Over-cap grace after a downgrade ────────────────────────────────
    // When a plan change lowers the ceiling below what is already activated,
    // nothing was ever cut: the cap only guards NEW activations, so a customer
    // who downgraded from 3 machines to 2 kept all three, permanently, for the
    // cheaper price. This records WHEN they went over, so the excess can be
    // released after a grace period instead of instantly (mid-session) or never.
    // NULL = within the ceiling, which is every licence until one downgrades.
    sqlx::query("ALTER TABLE licenses ADD COLUMN IF NOT EXISTS over_cap_since TIMESTAMPTZ")
        .execute(pool)
        .await?;

    // ── Short slug for licence keys ─────────────────────────────────────
    // The key format is {prefix}_{tenant}_{product}_{env}_{random}_{checksum},
    // and the product segment was `products.slug` verbatim. That slug is also
    // the URL segment (/products/litatoli/plans), so it grew with the product
    // names — turning a key that read `saw_acme_wid_live_…` into
    // `saw_acme_litatoli_live_…`.
    //
    // A separate column rather than shortening `slug`: the two are read by
    // different things and only one of them is a customer-facing string a
    // person retypes.
    sqlx::query("ALTER TABLE products ADD COLUMN IF NOT EXISTS key_slug VARCHAR(16)")
        .execute(pool)
        .await?;

    // ── The segment is STORED, never derived ───────────────────────────
    //
    // NULL used to mean "use the slug". That is a rule nobody can see: within
    // one catalogue four products minted `…_wid_…`, `…_lit_…`, `…_pim_…`,
    // `…_giz_…` and one minted `…_sawabona_…`, for a reason readable only in the
    // source. A customer retyping a key cannot know which of the two rules
    // applied to theirs.
    //
    // Backfilled with the slug, so every key already issued still reads exactly
    // as it did, and then made mandatory: from here the value is a row an
    // operator can see and change, not a branch in a function.
    // Backfilled and REPAIRED through the one shared rule — see
    // `key_generation::derive_key_slug`. It used to be `LEFT(slug, 16)`, which
    // is not the rule the API enforces: 16 characters against a limit of 8, and
    // an underscore left in place even though it adds a segment to every key
    // the product mints. On 2026-08-24 that had left 680 of 741 rows holding a
    // code `POST /products` would refuse to create.
    //
    // **Repairing this does not touch a key already issued.** Validation is by
    // hash of the whole key, and rotation takes the product segment from the
    // OLD key rather than from this column — so a customer holding a long
    // segment keeps it, keeps validating, and keeps rotating. What changes is
    // the segment the NEXT key carries, which is the whole point.
    //
    // Done in Rust rather than SQL so the rule has one implementation. A SQL
    // rewrite of it is a second copy, and the second copy is what drifted.
    repair_product_key_slugs(pool).await?;
    sqlx::query("ALTER TABLE products ALTER COLUMN key_slug SET NOT NULL")
        .execute(pool)
        .await?;

    // ── GPV (Geometric Proof Vector) support ───────────────────────────
    // Per-product flag to require GPV as a second proof factor.
    sqlx::query(
        "ALTER TABLE products ADD COLUMN IF NOT EXISTS require_gpv BOOLEAN NOT NULL DEFAULT FALSE",
    )
    .execute(pool)
    .await?;

    // ── License environments (sandbox vs production) ────────────────────
    // Logical environment a license belongs to ("live" / "test"). Stamped at
    // creation from the calling API key's environment; the management plane is
    // scoped by it. Existing rows default to "live" (back-compat).
    sqlx::query(
        "ALTER TABLE licenses ADD COLUMN IF NOT EXISTS environment VARCHAR(16) NOT NULL DEFAULT 'live'"
    )
    .execute(pool)
    .await?;

    // ── Device-cap seat model (CLI/on-prem vs SaaS/hosted) ──────────────
    // `true` (default): each device fingerprint consumes an activation slot
    // (bounded by max_activations) — the CLI/on-prem anti-piracy model.
    // `false`: validations never register a device nor consume an activation;
    // SaaS/hosted usage is metered by the gateway's quotas, so a redeploying
    // gateway can't churn the customer's device slots.
    sqlx::query(
        "ALTER TABLE licenses ADD COLUMN IF NOT EXISTS device_capped BOOLEAN NOT NULL DEFAULT true",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_licenses_environment ON licenses(environment)")
        .execute(pool)
        .await?;

    // ── Retire the legacy UNIQUE(product_id, tier) constraint ───────────
    // ADR-001 made `slug` the canonical per-product plan identifier and demoted
    // `tier` to a coarser display category, so a product may legitimately have
    // several plans that share a tier (e.g. "enterprise") as long as their slugs
    // differ. Per-product uniqueness is enforced solely by idx_plans_product_slug
    // (created in the ADR-001 migration below). This DROP IF EXISTS is a no-op on
    // a fresh DB and removes the stale index on an already-migrated one. Safe
    // without dedup: the index has been enforcing tier-uniqueness, so no two
    // existing rows share a (product_id, tier).
    sqlx::query("DROP INDEX IF EXISTS idx_plans_product_tier")
        .execute(pool)
        .await?;

    // ── Payment provider config singletons + one-to-one mappings ────────
    // Each `*_config` table holds the *single* config row for its provider, and
    // each `*_product_mappings` table maps a provider price/plan id to exactly
    // one product. The repository upsert (previously `ON CONFLICT (id)`) and the
    // webhook reverse-lookup assume those invariants but nothing enforced them,
    // so a fresh random-UUID insert could accumulate duplicate rows and make
    // `SELECT … LIMIT 1` / the reverse-lookup non-deterministic. Enforce the
    // invariants at the database level. Dedupe any accidental duplicates (keep
    // one row) FIRST so the unique index can be created on existing data.
    for table in PROVIDER_CONFIG_TABLES {
        // Per TENANT, not per table.
        //
        // This used to keep exactly one row and delete every other on each
        // boot. Once an ISV can hold their own payment credentials that is a
        // data-loss loop: their row would be deleted at the next restart and
        // their customers' money would silently start arriving in OUR account
        // again. The invariant that matters is "one configuration per tenant",
        // and `IS NOT DISTINCT FROM` is what makes NULL (the engine owner's
        // row) compare equal to NULL rather than to nothing.
        sqlx::query(&format!(
            "DELETE FROM {t} a USING {t} b \
              WHERE a.ctid < b.ctid AND a.tenant_id IS NOT DISTINCT FROM b.tenant_id",
            t = table
        ))
        .execute(pool)
        .await?;
        // The singleton index is what the old ON CONFLICT ((true)) targeted;
        // dropping it is required, not tidying — with it in place a second row
        // cannot exist at all.
        sqlx::query(&format!(
            "DROP INDEX IF EXISTS idx_{t}_singleton",
            t = table
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_{t}_tenant \
               ON {t} (tenant_id) WHERE tenant_id IS NOT NULL",
            t = table
        ))
        .execute(pool)
        .await?;
        // The owner's row is still a singleton — one engine, one owner — but
        // now only among rows that have no tenant.
        sqlx::query(&format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_{t}_owner \
               ON {t} ((tenant_id IS NULL)) WHERE tenant_id IS NULL",
            t = table
        ))
        .execute(pool)
        .await?;
    }
    for (table, id_col, _) in PROVIDER_MAPPING_TABLES {
        // Duplicates are one price mapped to one product twice. NOT one price
        // mapped to several products — that is a BUNDLE, and it is the shape
        // "naZelo Trust" is sold in: one payment, three licences.
        //
        // This swept on the price alone until 2026-08-12, and it ran on EVERY
        // boot: a bundle's second and third rows would have been deleted at the
        // next restart, silently turning three licences into one with nothing
        // logged. Exactly the trap the per-tenant provider rows fell into once.
        sqlx::query(&format!(
            "DELETE FROM {t} a USING {t} b \
             WHERE a.ctid < b.ctid AND a.{c} = b.{c} AND a.product_id = b.product_id",
            t = table,
            c = id_col
        ))
        .execute(pool)
        .await?;
        // The old index enforced the narrower rule; dropping it is required,
        // not tidying — with it in place a bundle's second row cannot exist.
        sqlx::query(&format!(
            "DROP INDEX IF EXISTS idx_{t}_{c}_unique",
            t = table,
            c = id_col
        ))
        .execute(pool)
        .await?;
        // The uniqueness index itself is created LATER, once the
        // `provider_account` column exists — see "Price identity is per
        // account" below. It cannot be created here: a `(price_id, product_id)`
        // index built at this point would be recreated on every boot by this
        // same `IF NOT EXISTS`, quietly restoring the cross-account rule the
        // later block drops.
    }

    Ok(())
}

/// Hash-only licence-key storage, pending key delivery, and the rich plan metadata of ADR-001 (slug, features, revisions, published schemas).
async fn migrate_key_hashing_and_plan_metadata(pool: &Pool<Postgres>) -> Result<()> {
    // ── Hash-only license key storage (FU2 follow-up) ──────────────────
    // Migrates the licenses table from plaintext key storage to
    // SHA-256 hex hash. The plaintext is shown to the customer once at
    // generation and never re-fetchable from the DB. Pattern matches
    // GitHub fine-grained PATs and the existing revoked_keys tombstone.
    //
    // Steps (idempotent):
    //   1. Add the `key_hash` column nullable, plus a unique index
    //      that allows multiple rows during the transition.
    //   2. Backfill `key_hash = sha256_hex(key)` for any rows that
    //      still hold a plaintext `key` and a NULL hash. Done in
    //      application code because Postgres lacks a built-in SHA-256
    //      function (pgcrypto would solve it but we deliberately
    //      avoid that extension dependency).
    //   3. SET NOT NULL on `key_hash` (no-op once filled).
    //   4. Drop the `key` column irrecoverably. Customers retain
    //      their plaintext locally; the issuer cannot help them
    //      recover it.
    sqlx::query("ALTER TABLE licenses ADD COLUMN IF NOT EXISTS key_hash VARCHAR(64)")
        .execute(pool)
        .await?;
    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_key_hash ON licenses(key_hash)")
        .execute(pool)
        .await?;
    // Backfill — only runs if the legacy `key` column still exists AND
    // there are rows missing a hash. Wrapped in a column-existence
    // check because once step 4 below has run, `licenses.key` is gone.
    let key_column_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_name = 'licenses' AND column_name = 'key'
        )",
    )
    .fetch_one(pool)
    .await?;
    if key_column_exists {
        let pending: Vec<(uuid::Uuid, String)> =
            sqlx::query_as("SELECT id, key FROM licenses WHERE key_hash IS NULL")
                .fetch_all(pool)
                .await?;
        for (id, plaintext_key) in pending {
            let hash = crate::crypto::primitives::sha256_hex(plaintext_key.as_bytes());
            sqlx::query("UPDATE licenses SET key_hash = $1 WHERE id = $2")
                .bind(&hash)
                .bind(id)
                .execute(pool)
                .await?;
        }
    }
    sqlx::query("ALTER TABLE licenses ALTER COLUMN key_hash SET NOT NULL")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE licenses DROP COLUMN IF EXISTS key")
        .execute(pool)
        .await?;

    // ── Pending license-key delivery (FU2 companion) ───────────────────
    // FU2 made `licenses.key` un-fetchable from the row, but a customer
    // who paid via Stripe still needs to learn their plaintext at
    // least once. Solution: the webhook handler stashes the plaintext
    // here, encrypted at rest with the master key + AAD = license_id;
    // the customer's first authenticated retrieval surfaces it
    // exactly once via `POST /licenses/{id}/pending-key`. After that
    // (`surfaced_at` set, or past `expires_at`) the row stays for
    // audit but yields 404. No second chance — same posture as the
    // create-response plaintext.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS pending_license_keys (
            license_id UUID PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
            plaintext_encrypted TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            surfaced_at TIMESTAMPTZ NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_pending_license_keys_expires_at \
         ON pending_license_keys(expires_at) WHERE surfaced_at IS NULL",
    )
    .execute(pool)
    .await?;

    // ── Rich plan metadata (ADR-001 step 2a) ───────────────────────────
    // Sawabona evolves from "Stripe Billing"-style narrow Plan (commercial
    // identity only) to "rich metadata blob" where each gateway publishes
    // its own JSON Schema and stores per-product enforcement config in
    // a JSONB column.  Each metadata write is event-sourced for SOC2 /
    // IEC 62304 audit traceability.  See _INFRA/adr/001-rich-plan-metadata.md.
    //
    // This migration adds:
    //   - plans.slug: canonical machine identifier (separate from the
    //     freeform `tier` field, which stays as a display category for
    //     back-compat).  Backfilled from `tier` on existing rows.
    //   - plans.metadata: opaque JSONB blob.  Default '{}' so existing
    //     rows keep working before any gateway pushes a schema.
    //   - plan_revisions: every metadata write becomes a row here; the
    //     `plans` row exposes the head of the chain.
    //   - product_plan_schemas: each gateway publishes its current
    //     Pydantic JSON Schema here at boot.  Admin-console UI uses it
    //     to render plan-creation forms; CreatePlan / PatchPlan handlers
    //     validate the inbound metadata blob against the latest version.

    // 1. plans.slug — ADD COLUMN nullable, backfill from `tier`, then
    //    SET NOT NULL.  Idempotent: skips the backfill if the column
    //    is already populated.
    sqlx::query("ALTER TABLE plans ADD COLUMN IF NOT EXISTS slug VARCHAR(50)")
        .execute(pool)
        .await?;
    // Backfill: copy `tier` into `slug` for any row where slug is still
    // NULL.  Existing tier values like "free" / "pro" / "widget_harmony"
    // are already valid slugs.  Safe because (a) tier is NOT NULL and
    // (b) we only touch rows where slug IS NULL — so re-running this
    // migration on an already-migrated DB is a no-op.
    sqlx::query("UPDATE plans SET slug = tier WHERE slug IS NULL")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE plans ALTER COLUMN slug SET NOT NULL")
        .execute(pool)
        .await?;
    // Length cap matches the documented contract in
    // a gateway's own plans client (50 chars max — covers the
    // longest existing slug `widget_business_all_inclusive`, 29 chars).
    // ALTER TYPE is conditional: skip if the column is already capped.
    let slug_is_unbounded: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM information_schema.columns
            WHERE table_name = 'plans' AND column_name = 'slug'
              AND character_maximum_length IS NULL
        )",
    )
    .fetch_one(pool)
    .await?;
    if slug_is_unbounded {
        sqlx::query("ALTER TABLE plans ALTER COLUMN slug TYPE VARCHAR(50)")
            .execute(pool)
            .await?;
    }
    // Per-product slug uniqueness.  License features reference
    // `plan:<slug>` so collisions within a product would resolve
    // ambiguously.  This is now the SOLE per-product plan uniqueness key:
    // the legacy (product_id, tier) unique index has been dropped above so
    // several plans may share a tier (a coarse display category) with
    // distinct slugs.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_plans_product_slug \
         ON plans(product_id, slug)",
    )
    .execute(pool)
    .await?;

    // 2. plans.metadata — opaque JSONB blob.  Default '{}' so existing
    //    rows are valid even before their gateway publishes a schema.
    //    Validation against `product_plan_schemas` happens at the API
    //    layer, not at the DB constraint level.
    sqlx::query(
        "ALTER TABLE plans ADD COLUMN IF NOT EXISTS metadata JSONB NOT NULL DEFAULT '{}'::jsonb",
    )
    .execute(pool)
    .await?;

    // 2b. plans.features — canonical feature-flag list (TEXT[]).  Distinct
    //     from the opaque per-product `metadata`: Sawabona understands this
    //     list and surfaces it verbatim in the validation response + JWT
    //     claims.  Default '{}' (empty array) so existing rows stay valid.
    sqlx::query("ALTER TABLE plans ADD COLUMN IF NOT EXISTS features TEXT[] NOT NULL DEFAULT '{}'")
        .execute(pool)
        .await?;

    // 2c. plans.lease_ttl_secs — floating-license lease TTL (seconds).  NULL =
    //     named-device plan (seats released only on explicit deactivate). When
    //     set, the device reaper auto-releases seats idle past this window.
    sqlx::query("ALTER TABLE plans ADD COLUMN IF NOT EXISTS lease_ttl_secs BIGINT")
        .execute(pool)
        .await?;

    // 2d. plans.device_capped — seat model inherited by licenses issued for
    // this plan. true (default) = device-capped (CLI/on-prem); false =
    // SaaS/hosted (server-side validations don't register devices or consume
    // activations — usage is metered by the consuming gateway's quotas).
    sqlx::query(
        "ALTER TABLE plans ADD COLUMN IF NOT EXISTS device_capped BOOLEAN NOT NULL DEFAULT true",
    )
    .execute(pool)
    .await?;

    // 3. plan_revisions — event-sourced metadata history.  Every
    //    metadata write to plans inserts a row here.  The `actor_*`
    //    columns are nullable because some writes (the seed script,
    //    backfill, etc.) are not tied to an admin API key.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS plan_revisions (
            id UUID PRIMARY KEY,
            plan_id UUID NOT NULL REFERENCES plans(id) ON DELETE CASCADE,
            schema_version INTEGER NOT NULL,
            metadata JSONB NOT NULL,
            actor_api_key_hash VARCHAR(64) NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;
    // Lookup pattern: "show me the metadata at time T for plan P".
    // Both id and (plan_id, created_at DESC) are useful indexes; the
    // PK already covers id.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_plan_revisions_plan_created \
         ON plan_revisions(plan_id, created_at DESC)",
    )
    .execute(pool)
    .await?;

    // 4. product_plan_schemas — JSON Schema published by each gateway
    //    at boot.  One row per (product_id, schema_version).  The
    //    admin-console UI reads the latest version to render its plan
    //    form; CreatePlan / PatchPlan handlers also use it to validate
    //    inbound metadata.  Idempotency: PUT /plan-schema upserts on
    //    (product_id, schema_version).
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS product_plan_schemas (
            product_id UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
            schema_version INTEGER NOT NULL,
            schema_json JSONB NOT NULL,
            posted_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            PRIMARY KEY (product_id, schema_version)
        )
        "#,
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// The UNIQUE product slug the catalog consolidates on, catalog read-tokens, and the webhook claim lease and fulfilment state machine.
async fn migrate_catalog_slug_and_webhook_state(pool: &Pool<Postgres>) -> Result<()> {
    // ── Consolidate the catalog on a UNIQUE product slug ────────────────
    // The original tables carried a `tenant_id` column encoding a
    // multi-tenant catalog that never existed: gateways calling
    // `GET /products/{slug}/plans` without an `X-Tenant-Id` header hit the
    // default tenant — a row nothing seeds — and got 404.  One `products`
    // row per slug, with plans referencing it, is the real model.
    //
    // Migration safety:
    //   1. Consolidate any existing duplicate slugs (rows sharing a slug
    //      across different `tenant_id` values).  Keep the lowest `id` UUID
    //      as canonical, repoint plans + licenses + payment mappings,
    //      delete the rest.
    //   2. Drop the now-meaningless tenant-scoped indexes and the vestigial
    //      `plans.tenant_id` (the `Plan` model carries no such field).
    //   3. Add the `UNIQUE(slug)` index on products.
    //
    // GATED ON THE ABSENCE OF THAT UNIQUE INDEX, not on the presence of
    // `products.tenant_id`, and it no longer drops that column.
    //
    // The original guard was self-perpetuating once ownership came back: a
    // later migration re-adds `products.tenant_id NOT NULL DEFAULT 'deftnt'`
    // for the billing kill-switch, so on the NEXT run the column existed
    // again, this block dropped it again, and the later one re-created it
    // empty. Every single `db migrate` therefore reset every product to the
    // default tenant — which is precisely the state the kill-switch reads to
    // decide whose products to deactivate. Verified 2026-07-26: four products
    // owned by three different tenants were all back on `deftnt` after one
    // bare `sawabona db migrate`.
    //
    // The unique index is the honest marker of "this database has already
    // been consolidated", and it is created once, below.
    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM pg_indexes
                WHERE schemaname = 'public' AND indexname = 'idx_products_slug'
            ) THEN
                -- Repoint FKs: plans, licenses, payment provider mappings.
                EXECUTE $sql$
                    WITH canonical AS (
                        SELECT slug, MIN(id::text)::uuid AS keeper FROM products GROUP BY slug
                    ),
                    redirects AS (
                        SELECT p.id AS old_id, c.keeper AS new_id
                        FROM products p
                        JOIN canonical c ON c.slug = p.slug
                        WHERE p.id <> c.keeper
                    )
                    UPDATE plans
                    SET product_id = r.new_id
                    FROM redirects r
                    WHERE plans.product_id = r.old_id
                $sql$;

                EXECUTE $sql$
                    WITH canonical AS (
                        SELECT slug, MIN(id::text)::uuid AS keeper FROM products GROUP BY slug
                    ),
                    redirects AS (
                        SELECT p.id AS old_id, c.keeper AS new_id
                        FROM products p
                        JOIN canonical c ON c.slug = p.slug
                        WHERE p.id <> c.keeper
                    )
                    UPDATE licenses
                    SET product_id = r.new_id
                    FROM redirects r
                    WHERE licenses.product_id = r.old_id
                $sql$;

                IF EXISTS (SELECT 1 FROM information_schema.tables
                           WHERE table_name = 'stripe_product_mappings') THEN
                    EXECUTE $sql$
                        WITH canonical AS (
                            SELECT slug, MIN(id::text)::uuid AS keeper FROM products GROUP BY slug
                        ),
                        redirects AS (
                            SELECT p.id AS old_id, c.keeper AS new_id
                            FROM products p JOIN canonical c ON c.slug = p.slug
                            WHERE p.id <> c.keeper
                        )
                        UPDATE stripe_product_mappings spm
                        SET product_id = r.new_id
                        FROM redirects r
                        WHERE spm.product_id = r.old_id
                    $sql$;
                END IF;
                IF EXISTS (SELECT 1 FROM information_schema.tables
                           WHERE table_name = 'paddle_product_mappings') THEN
                    EXECUTE $sql$
                        WITH canonical AS (
                            SELECT slug, MIN(id::text)::uuid AS keeper FROM products GROUP BY slug
                        ),
                        redirects AS (
                            SELECT p.id AS old_id, c.keeper AS new_id
                            FROM products p JOIN canonical c ON c.slug = p.slug
                            WHERE p.id <> c.keeper
                        )
                        UPDATE paddle_product_mappings m
                        SET product_id = r.new_id
                        FROM redirects r
                        WHERE m.product_id = r.old_id
                    $sql$;
                END IF;
                IF EXISTS (SELECT 1 FROM information_schema.tables
                           WHERE table_name = 'flutterwave_product_mappings') THEN
                    EXECUTE $sql$
                        WITH canonical AS (
                            SELECT slug, MIN(id::text)::uuid AS keeper FROM products GROUP BY slug
                        ),
                        redirects AS (
                            SELECT p.id AS old_id, c.keeper AS new_id
                            FROM products p JOIN canonical c ON c.slug = p.slug
                            WHERE p.id <> c.keeper
                        )
                        UPDATE flutterwave_product_mappings m
                        SET product_id = r.new_id
                        FROM redirects r
                        WHERE m.product_id = r.old_id
                    $sql$;
                END IF;

                -- product_plan_schemas FKs to products with ON DELETE
                -- CASCADE, so orphan schema rows are dropped naturally.

                DELETE FROM products
                WHERE id IN (
                    SELECT p.id
                    FROM products p
                    JOIN (SELECT slug, MIN(id::text)::uuid AS keeper FROM products GROUP BY slug) c
                      ON c.slug = p.slug
                    WHERE p.id <> c.keeper
                );

                -- The composite (tenant, slug) index is what the unique slug
                -- index replaces. `idx_products_tenant_id` is NOT dropped: the
                -- kill-switch selects products by owner and the later
                -- migration (re)creates exactly that index.
                --
                -- `products.tenant_id` itself is deliberately KEPT. Ownership
                -- is what the billing kill-switch acts on; dropping it here
                -- erased it on every migration.
                DROP INDEX IF EXISTS idx_products_tenant_slug;
            END IF;

            IF EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_name = 'plans' AND column_name = 'tenant_id'
            ) THEN
                DROP INDEX IF EXISTS idx_plans_tenant_id;
                ALTER TABLE plans DROP COLUMN IF EXISTS tenant_id;
            END IF;
        END $$;
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE UNIQUE INDEX IF NOT EXISTS idx_products_slug ON products(slug)")
        .execute(pool)
        .await?;

    // ── Read-tokens for the catalog snapshot endpoint ──────────────────
    // Optional gate (off by default).  When the operator turns
    // `catalog.read_token_required = true` on, every call to
    // `GET /products/{slug}/catalog-snapshot` must carry
    // `Authorization: ReadToken <token>`.  Tokens are minted from the
    // admin console; only the SHA-256 hash is stored, plaintext is
    // surfaced exactly once at creation (FU2 doctrine).
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS read_tokens (
            id UUID PRIMARY KEY,
            token_hash VARCHAR(64) NOT NULL,
            name VARCHAR(255) NOT NULL,
            description TEXT,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            revoked_at TIMESTAMP WITH TIME ZONE NULL
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_read_tokens_hash ON read_tokens(token_hash)",
    )
    .execute(pool)
    .await?;

    // ── Webhook delivery claim lease (C9) ──────────────────────────────
    // Every replica runs a dispatcher; without an atomic claim two replicas
    // select and POST the same due delivery. Add a per-worker lease so the
    // claim is `UPDATE … FOR UPDATE SKIP LOCKED` and only the owning worker
    // finalizes a row; an expired lease is re-claimable after a crash.
    sqlx::query("ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS locked_by UUID")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE webhook_deliveries ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ")
        .execute(pool)
        .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_claimable \
         ON webhook_deliveries(next_attempt_at) \
         WHERE status = 'pending'",
    )
    .execute(pool)
    .await?;

    // ── Webhook fulfillment state machine (C1) ─────────────────────────
    // `webhook_event_logs` previously carried only a boolean `processed`
    // flag set at the idempotency GATE — before license fulfillment ran.
    // A fulfillment failure therefore left the row marked done, losing the
    // paid purchase and blocking the provider's retry (it dedup'd as a
    // duplicate). Replace the boolean gate with a durable lifecycle:
    //   processing → succeeded            (fulfilled: license + pending-key durable)
    //   processing → failed               (retryable; provider re-delivery re-claims)
    // plus a unique BUSINESS idempotency key so two DISTINCT provider events
    // for the SAME purchase (e.g. Stripe checkout.session.completed AND
    // invoice.payment_succeeded) cannot each mint a license.
    // Existing rows default to 'succeeded' so a redeploy never reprocesses
    // history.
    sqlx::query(
        "ALTER TABLE webhook_event_logs ADD COLUMN IF NOT EXISTS status VARCHAR(20) NOT NULL DEFAULT 'succeeded'"
    )
    .execute(pool)
    .await?;
    sqlx::query("ALTER TABLE webhook_event_logs ADD COLUMN IF NOT EXISTS business_key TEXT")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE webhook_event_logs ADD COLUMN IF NOT EXISTS attempts INTEGER NOT NULL DEFAULT 0")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE webhook_event_logs ADD COLUMN IF NOT EXISTS last_error TEXT")
        .execute(pool)
        .await?;
    // `claimed_at` timestamps the moment a row entered `processing`, so a
    // concurrent redelivery can distinguish an IN-FLIGHT claim (skip) from a
    // STALE one left by a crashed worker (re-claim). Backfills to created_at.
    sqlx::query("ALTER TABLE webhook_event_logs ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ")
        .execute(pool)
        .await?;
    sqlx::query("UPDATE webhook_event_logs SET claimed_at = created_at WHERE claimed_at IS NULL")
        .execute(pool)
        .await?;
    // **Which payment account the event came from.**
    //
    // An ISV collecting on their own account registers their own webhook URL,
    // and every identifier in what they send is theirs: an event id, a payment
    // reference, a purchase id. Two ISVs can perfectly well choose the same
    // one — a Paystack reference is picked by the integrator, and a transaction
    // reference by whoever raised it. Scoped globally, the first ISV's payment
    // silences the second's, or the two are merged into one debt.
    //
    // Existing rows are the engine owner's own: that is the only account there
    // was until an ISV registered a URL of their own.
    // **A row written before this column existed is not the owner's.**
    //
    // It is a row whose account nobody recorded, and the two are not the same
    // thing. Labelling them all `@owner` says a payment that arrived on an
    // ISV's URL belongs to the engine owner — so when that ISV's provider
    // redelivers it, the scope no longer matches, the event reads as new, and a
    // licence is minted a second time for money that was taken once.
    //
    // Nor can the account be worked out afterwards. A licence names the BUYER's
    // tenant, which is who bought, not whose account collected — guessing one
    // from the other attributes payments to the wrong ISV, which is worse than
    // admitting they are unattributed.
    //
    // So they are marked, and the claim below checks that mark across accounts
    // before accepting anything as new. Added without a default first, so the
    // rows that predate it are distinguishable from the ones that follow.
    sqlx::query(
        "ALTER TABLE webhook_event_logs ADD COLUMN IF NOT EXISTS \
         provider_account VARCHAR(128)",
    )
    .execute(pool)
    .await?;
    sqlx::query(&format!(
        "UPDATE webhook_event_logs SET provider_account = '{LEGACY_PAYMENT_ACCOUNT}' \
          WHERE provider_account IS NULL"
    ))
    .execute(pool)
    .await?;
    sqlx::query(
        "ALTER TABLE webhook_event_logs \
         ALTER COLUMN provider_account SET DEFAULT '@owner'",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "ALTER TABLE webhook_event_logs \
         ALTER COLUMN provider_account SET NOT NULL",
    )
    .execute(pool)
    .await?;

    // An event id is unique WITHIN a provider account; two accounts may hand
    // out the same one, and one payment must not then hide the other.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_webhook_event_logs_account_event \
         ON webhook_event_logs(provider, provider_account, event_id)",
    )
    .execute(pool)
    .await?;
    sqlx::query("DROP INDEX IF EXISTS idx_webhook_event_logs_provider_event_id")
        .execute(pool)
        .await?;

    // Business idempotency: at most one non-terminal-or-succeeded row per
    // (payment account + provider purchase/subscription + plan). Partial index
    // so legacy / non-license events (business_key IS NULL) are unconstrained.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_webhook_event_logs_account_business \
         ON webhook_event_logs(provider_account, business_key) \
         WHERE business_key IS NOT NULL",
    )
    .execute(pool)
    .await?;
    sqlx::query("DROP INDEX IF EXISTS idx_webhook_event_logs_business_key")
        .execute(pool)
        .await?;

    Ok(())
}

/// Provider price to plan mapping, idempotent keyless usage, unattributed purchases, and what payment bought each licence.
async fn migrate_pricing_and_payment_linkage(pool: &Pool<Postgres>) -> Result<()> {
    // ── Provider price → SPECIFIC plan mapping (C2) ────────────────────
    // The `*_product_mappings` tables mapped a provider price/plan id to a
    // PRODUCT only; license creation then picked the *first active* plan,
    // so a product with several active plans issued an arbitrary
    // entitlement. Add a nullable `plan_id` to pin each provider price to
    // the exact plan it sells. Left nullable (fresh mappings must set it;
    // resolution fails closed on NULL). Best-effort backfill for the
    // unambiguous single-active-plan case mirrors the slug/tier backfill
    // above — idempotent, only touches rows where plan_id IS NULL.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        // No DB-level FK to plans(id) on purpose: an ADD-COLUMN-with-FK takes a
        // cross-table AccessExclusiveLock (mapping + plans) that deadlocks under
        // concurrent migration. Plan integrity is enforced in code
        // (`fulfill_license` rejects a missing/inactive/mismatched plan, failing
        // closed); `product_id`'s FK already anchors the mapping to a product.
        sqlx::query(&format!(
            "ALTER TABLE {t} ADD COLUMN IF NOT EXISTS plan_id UUID",
            t = table
        ))
        .execute(pool)
        .await?;
        // Backfill only where the product has exactly one active plan —
        // otherwise leave NULL and let resolution fail closed.
        sqlx::query(&format!(
            // Postgres has no `min(uuid)`; the group has exactly one row
            // (HAVING COUNT(*) = 1), so `MIN(id::text)::uuid` deterministically
            // yields that single active plan's id — the same idiom used by the
            // product-dedupe backfills above.
            "UPDATE {t} m SET plan_id = sub.pid FROM ( \
                SELECT product_id, MIN(id::text)::uuid AS pid FROM plans WHERE is_active = true \
                GROUP BY product_id HAVING COUNT(*) = 1 \
             ) sub \
             WHERE m.plan_id IS NULL AND m.product_id = sub.product_id",
            t = table
        ))
        .execute(pool)
        .await?;
    }

    // Clear legacy payment-provider secrets that were written with the
    // pre-2026-05-13 format (raw ciphertext as text, no nonce, no JSON
    // envelope). Those rows are unreadable by the current factory
    // because `decode_encrypted_secret` expects `base64(serde_json(Cipher))`.
    //
    // We do NOT attempt to migrate them — the old format was lossy
    // (`String::from_utf8(...).unwrap_or_else(|_| api_key.clone())`
    // could fall back to the plaintext key) and re-encrypting requires
    // the original key, which may have rotated. We DELETE legacy rows
    // and log a WARN per row so operators re-enter the secret via the
    // admin API.
    clear_legacy_provider_secrets(pool).await?;

    // ── License `pending_activation` status ─────────────────────────────
    // A rotation REPLACEMENT license can be minted non-validatable: it lands
    // in `pending_activation` and only `POST /licenses/{id}/activate` flips it
    // to `active`. The licenses table's inline status CHECK constraint on
    // older DBs only allows the original four values, so widen it. Drop the
    // (deterministically-named) constraint then re-add it with the extra
    // value — idempotent across re-runs because the drop is `IF EXISTS`.
    sqlx::query("ALTER TABLE licenses DROP CONSTRAINT IF EXISTS licenses_status_check")
        .execute(pool)
        .await?;
    sqlx::query(
        "ALTER TABLE licenses ADD CONSTRAINT licenses_status_check \
         CHECK (status IN ('active', 'expired', 'suspended', 'revoked', 'pending_activation'))",
    )
    .execute(pool)
    .await?;

    // ── Idempotent keyless usage (replay must not double-bill) ──────────
    // The keyless usage endpoint (`POST /api/v1/licenses/usage`) increments a
    // license's metered usage. An at-least-once SDK replay (server committed but
    // the response was lost, so the client re-buffers and retries the SAME
    // delta) would otherwise bill twice. Add an OPTIONAL client-supplied
    // `idempotency_key` plus the resulting total, scoped UNIQUE per-license, so a
    // repeated key returns the prior recorded result without incrementing again.
    // A NULL key preserves today's always-increment behaviour (partial index).
    sqlx::query(
        "ALTER TABLE quota_consumption_events ADD COLUMN IF NOT EXISTS idempotency_key TEXT",
    )
    .execute(pool)
    .await?;
    // `result_new_total` records the period usage AFTER the event so a replay can
    // reconstruct the exact original decision (including for unlimited plans,
    // where quota_remaining is NULL and cannot back out the total).
    sqlx::query(
        "ALTER TABLE quota_consumption_events ADD COLUMN IF NOT EXISTS result_new_total BIGINT",
    )
    .execute(pool)
    .await?;
    // Per-license uniqueness of the key. Partial (WHERE idempotency_key IS NOT
    // NULL) so the vast majority of legacy / keyless events are unconstrained,
    // and two DISTINCT deltas that each carry a key still coexist.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_quota_events_license_idempotency \
         ON quota_consumption_events(license_id, idempotency_key) \
         WHERE idempotency_key IS NOT NULL",
    )
    .execute(pool)
    .await?;

    // ── Webhook-secret columns must hold CIPHERTEXT, not a raw secret ───
    // These columns were sized varchar(255) when they held the provider's
    // secret verbatim (~40 chars). Encrypting them at rest changed the stored
    // value to base64(json(Cipher)) — ~464 chars for a 38-char secret — which
    // no longer fits, so every write failed and NO provider webhook secret
    // could be stored at all: the seed logged a warning and carried on, and
    // inbound payment webhooks were then rejected with "Provider not
    // configured". Widen to TEXT, matching the `*_encrypted` columns that were
    // already sized for ciphertext.
    for table in SIGNED_WEBHOOK_CONFIG_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ALTER COLUMN webhook_secret TYPE TEXT"
        ))
        .execute(pool)
        .await?;
    }

    // ── Unattributed purchases ──────────────────────────────────────────
    // A paid webhook that carries no signed tenant reference still mints a
    // license (refusing would lose a purchase the customer already paid for),
    // but it lands under the default tenant where its buyer cannot see it.
    // A log line is not a work queue, so each one is recorded here instead:
    // the provider + purchase reference give an operator what they need to
    // match it against the PSP dashboard and transfer it to the right tenant.
    //
    // Provider handles only — no customer identity. Rows are NOT marked
    // resolved by a second write; "still unattributed" is derived from the
    // license itself (see `list_unattributed_licenses`), so the queue cannot
    // drift out of sync with reality.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS unresolved_payments (
            provider VARCHAR(50) NOT NULL,
            event_id TEXT NOT NULL,
            provider_account VARCHAR(128),
            price_ref TEXT,
            purchase_ref TEXT,
            reason TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 1,
            first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            resolved_at TIMESTAMPTZ,
            PRIMARY KEY (provider, event_id)
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_unresolved_payments_open \
         ON unresolved_payments(last_seen DESC) WHERE resolved_at IS NULL",
    )
    .execute(pool)
    .await?;

    // ── Paid, and the engine does not know what for ────────────────────
    //
    // **A payment the engine cannot resolve used to leave nothing behind.**
    // The intake answers 503 so the provider retries — right, because a
    // mapping an operator can still pin is worth asking again for — and wrote
    // no record at all. So nobody was told there was anything to pin, the
    // provider's retries ran down on their own schedule, and when they
    // stopped the money had moved and the only trace was a log line that had
    // scrolled away.
    //
    // Seen on 2026-09-04: a completed mobile-money purchase was refused eight
    // times over three hours for a price reference the engine could not read.
    // It was recovered because someone happened to be watching the log.
    //
    // No payload is stored. The reference the payment named and the reason it
    // could not be used are what an operator acts on; the rest is the
    // customer's business and is one breach away from being everyone's.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS unattributed_licenses (
            license_id UUID PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
            provider VARCHAR(50) NOT NULL,
            purchase_ref TEXT,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_unattributed_licenses_created_at \
         ON unattributed_licenses(created_at DESC)",
    )
    .execute(pool)
    .await?;

    // ── License ↔ subscription linkage ──────────────────────────────────
    // The provider's subscription id, recorded when a license is minted from a
    // recurring purchase. It is the ONLY durable handle a later cancellation
    // event shares with the license it must end: without it, "this subscription
    // stopped" cannot be turned into "suspend exactly that license", and the
    // alternative — suspending every license of the tenant — would cut off a
    // customer's OTHER, still-paid products.
    //
    // A side table rather than a column on `licenses`: this is payment
    // linkage, not licensing state, and keeping it separate means it can be
    // purged on its own and the licensing core stays free of provider concepts.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS license_subscriptions (
            license_id UUID PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
            provider VARCHAR(50) NOT NULL,
            subscription_ref TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;
    // The cancellation lookup: (provider, subscription_ref) → licenses.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_license_subscriptions_ref \
         ON license_subscriptions(provider, subscription_ref)",
    )
    .execute(pool)
    .await?;

    // ── What payment bought each licence ────────────────────────────────
    //
    // `license_subscriptions` answers "what pays for this licence", and it is
    // only written when there IS a subscription. A one-off purchase — the
    // prepaid period, the mobile-money wallet, everything sold outright —
    // recorded nothing, so nothing could find the licence a given payment
    // bought.
    //
    // That is what made a refund unactionable: the money goes back, and the
    // licence it paid for is unreachable. This is the missing half of the
    // kill-switch — cancellation was handled, reversal was not.
    //
    // Written for EVERY licence, subscription or not, in the same transaction
    // that mints it: a licence whose funding is unrecorded can never be undone
    // when that funding is reversed, and a linkage written separately could
    // fail after the licence was already durable.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS license_purchases (
            license_id UUID PRIMARY KEY REFERENCES licenses(id) ON DELETE CASCADE,
            provider VARCHAR(50) NOT NULL,
            purchase_ref TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;
    // The reversal lookup: (provider, purchase_ref) → licences.
    //
    // NOT unique: one payment can mint more than one licence (a seat purchase
    // that issues per-seat keys), and a refund of that payment has to reach all
    // of them.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_license_purchases_ref \
         ON license_purchases(provider, purchase_ref)",
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Product ownership, and what a price row has to say: billing interval, duration, amount, prepaid, and which one is current.
async fn migrate_product_ownership_and_price_shape(pool: &Pool<Postgres>) -> Result<()> {
    // ── Products: ownership ─────────────────────────────────────────────
    // `tenant_id` is in the CREATE TABLE, so a database built from scratch has
    // it — but one created before it was added does NOT, and CREATE TABLE IF
    // NOT EXISTS will never retrofit it. The kill-switch selects products BY
    // this column, so on such a database it would fail outright instead of
    // cutting an unpaid ISV off. Add it explicitly.
    sqlx::query(
        "ALTER TABLE products ADD COLUMN IF NOT EXISTS tenant_id \
         VARCHAR(255) NOT NULL DEFAULT 'deftnt'",
    )
    .execute(pool)
    .await?;
    sqlx::query("CREATE INDEX IF NOT EXISTS idx_products_tenant_id ON products(tenant_id)")
        .execute(pool)
        .await?;

    // ── Provider mappings: how often the price bills ────────────────────
    // A subscription license must expire when the money stops covering it. The
    // payload states the period on an invoice event, but NOT on a checkout
    // session — so without this the license born from a session falls back to
    // a flat year and outlives its funding.
    //
    // The interval belongs on the MAPPING, not the plan: a plan carries both a
    // monthly and an annual price, so it has no single interval; one mapping
    // row per provider price is exactly where "monthly" is a fact.
    //
    // Nullable on purpose. NULL means "unknown", never "monthly" — guessing
    // would cut an annual customer off after a month.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS billing_interval VARCHAR(16)"
        ))
        .execute(pool)
        .await?;
    }

    // ── Products: distinguish a billing cut-off from a manual deactivation ──
    // The kill-switch flips `is_active` off for every product of a tenant whose
    // platform subscription lapsed. When they pay again only THOSE products may
    // come back: a product an operator deliberately retired must stay retired,
    // so the reason for the deactivation has to be recorded, not inferred.
    sqlx::query(
        "ALTER TABLE products ADD COLUMN IF NOT EXISTS deactivated_by_billing \
         BOOLEAN NOT NULL DEFAULT FALSE",
    )
    .execute(pool)
    .await?;

    // ── Price mappings: one CURRENT price per plan, the rest kept for renewals ──
    // A Stripe price is immutable: changing a tariff means creating a new price
    // and archiving the old one, never editing it. So a plan accumulates
    // mappings over its life, and the two questions asked of this table stop
    // having the same answer:
    //
    //   "what do I sell today?"        → exactly one row per (plan, interval)
    //   "what did THIS invoice buy?"   → possibly a long-retired row
    //
    // Deleting the superseded row answers the first and breaks the second: a
    // customer who subscribed at the old tariff renews on the OLD price id, and
    // with its mapping gone the renewal resolves no product and the licence
    // silently stops being extended. Grandfathering is therefore not a policy
    // choice here — it is what keeps existing subscribers working, and it falls
    // out of never mutating a price.
    sqlx::query(
        "ALTER TABLE stripe_product_mappings ADD COLUMN IF NOT EXISTS is_current \
         BOOLEAN NOT NULL DEFAULT TRUE",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "ALTER TABLE stripe_product_mappings ADD COLUMN IF NOT EXISTS superseded_at \
         TIMESTAMP WITH TIME ZONE",
    )
    .execute(pool)
    .await?;

    // ── Any duration, not only a billing cadence ────────────────────────
    // A subscription has a CADENCE — it renews every month or every year, and
    // "month" is the right word for it. A prepaid period has a DURATION, and
    // there is no reason it should be one of two values: an ISV giving a
    // customer three months, or thirty days, or a fortnight, is doing something
    // ordinary that the cadence vocabulary cannot express.
    //
    // So the two are different columns rather than one stretched to cover both.
    // NULL on a subscription row; set on a one-off, where it is what the
    // licence's lifetime is taken from.
    //
    // On EVERY provider's mapping table, not only one: the reverse lookup that
    // answers "what did this invoice buy?" is a single query over `{table}`,
    // so a column present on one and absent on the others makes that query fail
    // at the first payment through any of them.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS duration_days INTEGER"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS one_off BOOLEAN NOT NULL DEFAULT FALSE"
        ))
        .execute(pool)
        .await?;
    }

    // ── "Is this still on sale?", on every provider's table ─────────────
    //
    // `is_current` and `superseded_at` were added to Stripe's table alone,
    // because Stripe was the only provider anything sold through. The forward
    // query — what is on sale today — is a single statement over `{table}`, so
    // the moment it is asked about a second provider it fails on a column that
    // is not there. Which is what happened, on the first request for a
    // Flutterwave catalogue.
    //
    // The default is TRUE: a mapping that predates this column was never
    // retired, so treating it as current is the only reading that keeps
    // existing rows sellable.
    // Stripe is absent on purpose: it already carried the column.
    for (table, _, _) in PROVIDER_MAPPING_TABLES
        .iter()
        .filter(|(t, _, _)| *t != "stripe_product_mappings")
    {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS is_current \
             BOOLEAN NOT NULL DEFAULT TRUE"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS superseded_at \
             TIMESTAMP WITH TIME ZONE"
        ))
        .execute(pool)
        .await?;
    }

    // ── An amount, for providers that are told one ──────────────────────
    //
    // Stripe is asked for a PRICE: the amount lives at the provider, cannot be
    // edited, and is read back when a catalogue is built. Several providers
    // work the other way — a hosted payment is opened with an amount and a
    // currency, and there is no price object at all. A one-off through one of
    // them therefore has nowhere to keep its amount except here.
    //
    // NULL on a Stripe row, and that is not an omission: filling it there would
    // create a second copy of a figure the provider already owns, which is
    // exactly how a page comes to advertise what a checkout will not charge.
    //
    // Minor units (cents), integer. Money in a float is a rounding error
    // waiting for a large invoice.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS amount_minor BIGINT"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS currency VARCHAR(8)"
        ))
        .execute(pool)
        .await?;
    }

    // ── Prepaid beside subscription ─────────────────────────────────────
    // A plan can be sold two ways at the same cadence: a subscription that
    // renews, and a period paid once up front. They are not alternatives — the
    // second exists because an entire market cannot buy the first, having no
    // payment method a provider can charge again by itself.
    //
    // Without this column the uniqueness below reads (plan, interval) and the
    // two collide, so a plan could carry an annual subscription OR a prepaid
    // year, never both.
    // (Also added to every provider's table above; kept because an existing
    // deployment ran this statement before the loop existed.)
    sqlx::query(
        "ALTER TABLE stripe_product_mappings ADD COLUMN IF NOT EXISTS one_off \
         BOOLEAN NOT NULL DEFAULT FALSE",
    )
    .execute(pool)
    .await?;
    // The old index is what enforced the narrower rule; dropping it is
    // required, not tidying — with it in place the second price cannot exist.
    sqlx::query("DROP INDEX IF EXISTS idx_stripe_mappings_current")
        .execute(pool)
        .await?;

    // Guards the "what do I sell today?" question at the schema level: two
    // sellable prices for the same plan, interval AND sale shape is the
    // ambiguity that makes a checkout bill an amount nobody chose. A
    // subscription and a prepaid period are different answers to different
    // questions, so they no longer collide.
    sqlx::query("DROP INDEX IF EXISTS idx_stripe_mappings_current_v2")
        .execute(pool)
        .await?;
    // The index itself is created LATER, once `provider_account` exists — see
    // "Price identity is per account" below. Creating a v3 here would have it
    // recreated on every boot, and v3 spans accounts: two sellers offering the
    // same plan at the same cadence is two legitimate current rows, and v3
    // forbids the second one.

    // ── Licence audit trail: one table for the whole lifecycle ─────────
    // `validation_logs` was named after the only verb it recorded, and it
    // recorded none — nothing ever inserted a row. Ten endpoints mutate or
    // interrogate a licence (validate, activate, revoke, rotate, transfer,
    // heartbeat, offline-token, …) and the ones a dispute actually turns on are
    // NOT validation: "you revoked me without notice", "I never transferred
    // this licence", "my key changed by itself". A trail covering one verb out
    // of ten is not a trail.
    //

    Ok(())
}

/// The licence audit trail (renamed, then widened), the database's own trail, ISV branding, and the checkout intent.
async fn migrate_audit_branding_and_checkout(pool: &Pool<Postgres>) -> Result<()> {
    // Renamed rather than replaced so the rows already written survive; the
    // rename is guarded so a second run is a no-op.
    sqlx::query(
        r#"
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM information_schema.tables
                       WHERE table_name = 'validation_logs')
               AND NOT EXISTS (SELECT 1 FROM information_schema.tables
                               WHERE table_name = 'license_audit_log') THEN
                ALTER TABLE validation_logs RENAME TO license_audit_log;
                ALTER TABLE license_audit_log RENAME COLUMN is_valid TO succeeded;
                ALTER TABLE license_audit_log RENAME COLUMN validated_at TO occurred_at;
            END IF;
        END $$;
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS license_audit_log (
            id UUID PRIMARY KEY,
            tenant_id VARCHAR(255) NOT NULL DEFAULT 'deftnt',
            license_id UUID REFERENCES licenses(id) ON DELETE CASCADE,
            succeeded BOOLEAN NOT NULL,
            occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
            ip_address VARCHAR(45),
            user_agent VARCHAR(500),
            error_message VARCHAR(1000)
        )
        "#,
    )
    .execute(pool)
    .await?;

    // Which act this row is about. Defaulted to 'validate' so the rows carried
    // over from `validation_logs` keep their meaning without a data migration.
    sqlx::query(
        "ALTER TABLE license_audit_log ADD COLUMN IF NOT EXISTS \
         event VARCHAR(40) NOT NULL DEFAULT 'validate'",
    )
    .execute(pool)
    .await?;

    // WHO did it. Null for an act the licence holder performed on themselves
    // (a validation); set for an operator or an API key acting on a licence,
    // which is exactly what a contested revocation needs to name.
    sqlx::query("ALTER TABLE license_audit_log ADD COLUMN IF NOT EXISTS actor VARCHAR(255)")
        .execute(pool)
        .await?;

    // Denormalised so the trail survives its licence: `ON DELETE CASCADE`
    // removes the rows, but a tenant deletion should not be able to erase the
    // record that a product's licence existed at all.
    sqlx::query("ALTER TABLE license_audit_log ADD COLUMN IF NOT EXISTS product_id UUID")
        .execute(pool)
        .await?;

    // Act-specific facts — the device transferred, the old/new expiry, the
    // reason given for a revocation. JSONB rather than columns because each
    // verb has different ones and a wide sparse table ages badly.
    sqlx::query("ALTER TABLE license_audit_log ADD COLUMN IF NOT EXISTS details JSONB")
        .execute(pool)
        .await?;

    // A key that resolved to NO licence. `license_id` is nullable precisely for
    // this: someone sweeping keys against the engine used to be invisible, and
    // a full key must never be stored, so only a fingerprint is.
    sqlx::query(
        "ALTER TABLE license_audit_log ADD COLUMN IF NOT EXISTS key_fingerprint VARCHAR(64)",
    )
    .execute(pool)
    .await?;

    sqlx::query("ALTER TABLE license_audit_log ALTER COLUMN license_id DROP NOT NULL")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_license_audit_product_time \
         ON license_audit_log(product_id, occurred_at DESC)",
    )
    .execute(pool)
    .await?;

    // Unresolved-key sweeps are read by fingerprint over a time window; without
    // this the detection query scans the whole trail.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_license_audit_unresolved \
         ON license_audit_log(occurred_at DESC) WHERE license_id IS NULL",
    )
    .execute(pool)
    .await?;

    // ── Redact payment payloads captured before PII minimisation ────────
    // Until that change, every inbound payment webhook was stored with its
    // RAW provider payload — customer email, name, address, card metadata —
    // in clear, with no retention. Ceasing to write new ones does nothing
    // about what is already at rest, which is where the exposure actually
    // lives, so the historical rows are scrubbed here.
    redact_legacy_webhook_payloads(pool).await?;

    // ── The database's own record of what happened to a licence ─────────
    //
    // `license_audit_log` is written by the APPLICATION and answers "what did
    // the application do". It cannot answer "what happened to the data": a
    // `psql` session changes a licence and writes nothing. This trail is
    // written by the database, so it holds whatever the connection.
    //
    // It shipped first as a hand-run script under scripts/sql/. That was a
    // mistake of the same family this trail exists to catch: a protection
    // applied out of band is present on the one database somebody remembered,
    // and absent everywhere else — a fresh install, a restored backup, a
    // second region, a test database — with nothing to tell the two apart.
    // Migrations put it everywhere, once.
    //
    // The guarantee is unchanged. Migrations run under the owning role, so the
    // trigger belongs to the owner; the application connects as a role that
    // owns no table, and in PostgreSQL only an owner may disable a trigger.
    run_license_db_audit_migration(pool).await?;

    // ── Retire the Square tables ────────────────────────────────────────
    // The provider is gone from the engine; leaving its tables behind means a
    // fresh deployment and an upgraded one disagree about the schema, which is
    // how a query that "works everywhere" turns out to work only on the old
    // boxes.
    drop_retired_square_tables(pool).await?;

    // ── Whose name is on what an ISV's customers see ────────────────────
    //
    // An ISV reselling through this engine had our vocabulary in front of
    // their own customers and no way to change it: every licence key they
    // issued began `saw_`, and the billing portal we build on THEIR payment
    // account was headed with a sentence we chose. Neither is a setting an
    // operator should have to ask for.
    //
    // One row per tenant, every column optional: absent means "use the
    // engine's default", which is what every deployment had before this
    // existed. Nothing here is a secret and nothing is customer data — it is
    // the ISV's own public identity.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS tenant_branding (
            tenant_id VARCHAR(128) PRIMARY KEY,
            key_prefix VARCHAR(16),
            display_name VARCHAR(255),
            support_email VARCHAR(255),
            logo_url VARCHAR(500),
            primary_color VARCHAR(7),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;

    // ── Whose key signs an ISV's entitlements ───────────────────────────
    //
    // Every signed entitlement was signed under one key — ours — so an ISV's
    // SDK pinned our public key and the identity behind the evidence their
    // customers verify was the platform's. For an ISV selling into a regulated
    // market that is the objection: if you sign for me, you can sign as me.
    //
    // One row per tenant. No row means the engine's own key, which is what
    // every deployment had before this table existed. The seed is sealed with
    // the tenant id as associated data, so a row lifted from one tenant to
    // another does not decrypt: a key is bound to whose it is.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS tenant_signing_keys (
            tenant_id VARCHAR(128) PRIMARY KEY,
            kid VARCHAR(64) NOT NULL,
            secret_cipher JSONB NOT NULL,
            public_key_b64 TEXT NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;

    // ── What was bought, decided when it was bought ─────────────────────
    //
    // Fulfilment used to re-read the mapping table when the payment webhook
    // arrived, which means it read the catalogue as it is NOW rather than as it
    // was when the customer was shown a price. Deactivate a plan or a product
    // between the two and the purchase becomes unfulfillable: the money is
    // taken and the licence can never be minted, because the rows fulfilment
    // looks for are gone.
    //
    // The intent is written when the session opens and read when the payment
    // lands. It is the authority — the catalogue may change freely afterwards.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS metered_usage_reports (
            tenant_id VARCHAR(128) NOT NULL,
            provider VARCHAR(32) NOT NULL,
            meter VARCHAR(128) NOT NULL,
            -- The billing period the total belongs to, "YYYY-MM".
            period VARCHAR(16) NOT NULL,
            -- What has already been SENT to the provider for this period.
            --
            -- **Why the engine remembers.** A gateway reports a cumulative
            -- total, which is what makes a replayed report harmless. Stripe's
            -- meters aggregate by SUM over events, so what goes out has to be
            -- the difference since the last one. The difference cannot be
            -- computed without knowing what was already sent, and the only
            -- place that can know is here — the gateway measures, it does not
            -- track what we managed to deliver.
            --
            -- It also makes a lost report self-healing: the next total sends
            -- everything that never arrived, rather than only its own slice.
            reported_total BIGINT NOT NULL DEFAULT 0,
            -- How many units make one charged block, as the product sells it.
            -- Stripe applies it on the price (`transform_quantity`); Paddle is
            -- charged in blocks, so somebody has to convert, and only the
            -- product knows the number.
            block_size BIGINT NOT NULL DEFAULT 1,
            -- What has already been CHARGED, in the same units as
            -- `reported_total` — not in blocks.
            --
            -- **Same units on purpose.** A count of blocks is only meaningful
            -- beside the block size it was computed with, and that size can
            -- change when a product changes what it sells in: the stored figure
            -- would then be in old blocks and the comparison silently wrong.
            -- Units are stable, and the blocks are derived from both columns at
            -- the moment they are needed.
            --
            -- On a provider that meters continuously the two move together. On
            -- one that cannot meter, volume is measured all month and charged
            -- once — so the gap between them is exactly what is owed, and it is
            -- what a cancellation has to settle before the subscription is gone.
            settled_total BIGINT NOT NULL DEFAULT 0,
            updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            PRIMARY KEY (tenant_id, provider, meter, period)
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        ALTER TABLE metered_usage_reports
            ADD COLUMN IF NOT EXISTS block_size BIGINT NOT NULL DEFAULT 1,
            ADD COLUMN IF NOT EXISTS settled_total BIGINT NOT NULL DEFAULT 0,
            DROP COLUMN IF EXISTS settled_blocks
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS checkout_intents (
            id UUID PRIMARY KEY,
            provider VARCHAR(32) NOT NULL,
            -- NULL until the provider hands one back. The row is written BEFORE
            -- the provider is called, so a session that exists at the provider
            -- can never exist without an intent here.
            session_id VARCHAR(255),
            tenant_id VARCHAR(128) NOT NULL,
            tenant_slug VARCHAR(64),
            one_off BOOLEAN NOT NULL,
            billing_interval VARCHAR(16),
            duration_days INTEGER,
            amount_minor BIGINT,
            currency VARCHAR(8),
            seats INTEGER NOT NULL DEFAULT 1,
            -- [{"product_id": "...", "plan_id": "..."}], in the order the
            -- checkout resolved them. A bundle is several; one is the ordinary
            -- sale. Stored rather than re-derived, which is the whole point.
            members JSONB NOT NULL,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            -- pending -> open (session attached) -> fulfilled.
            --
            -- Two terminal failures, and the difference is whether money moved:
            --   abandoned        the session was never made payable. Nobody paid.
            --   paid_unfulfilled a successful-payment webhook arrived and the
            --                    purchase cannot be delivered. A refund is owed.
            -- Labelling the first as the second fills the refund queue with
            -- purchases nobody paid for, and an operator who refunds from that
            -- list refunds nothing, repeatedly.
            status VARCHAR(24) NOT NULL DEFAULT 'pending',
            unfulfillable_reason TEXT,
            -- Set when a person has settled the debt with the provider. The
            -- provider's own refund id, so the claim can be checked.
            refunded_at TIMESTAMP WITH TIME ZONE,
            refund_reference VARCHAR(255),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            settled_at TIMESTAMP WITH TIME ZONE
        )
        "#,
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Bring a checkout table created by an earlier build up to shape, then the refund queue and the debts of payments we cannot attribute.
async fn migrate_checkout_repair_and_refunds(pool: &Pool<Postgres>) -> Result<()> {
    // Bring a table created by an earlier build up to the shape above.
    //
    // `CREATE TABLE IF NOT EXISTS` does nothing to a table that already exists,
    // so a database that ran the first version of this migration keeps its
    // first-version shape — and then the index below, which reads a column that
    // shape does not have, fails and takes the whole migration with it. Three
    // things differ, not one, and every one of them breaks something:
    //
    //   refunded_at / refund_reference   missing -> the queue index cannot be
    //                                    built, and migration stops here
    //   session_id NOT NULL              -> an intent cannot be recorded before
    //                                    the provider is called, which is the
    //                                    ordering that makes it durable
    //   status DEFAULT 'open'            -> a new intent is born payable, and
    //                                    attaching its session is then refused
    //
    // Each statement is a no-op on a table that already has the right shape, so
    // running migrations twice changes nothing the second time.
    for statement in [
        "ALTER TABLE checkout_intents ADD COLUMN IF NOT EXISTS \
         refunded_at TIMESTAMP WITH TIME ZONE",
        "ALTER TABLE checkout_intents ADD COLUMN IF NOT EXISTS \
         refund_reference VARCHAR(255)",
        "ALTER TABLE checkout_intents ALTER COLUMN session_id DROP NOT NULL",
        "ALTER TABLE checkout_intents ALTER COLUMN status SET DEFAULT 'pending'",
    ] {
        sqlx::query(statement).execute(pool).await?;
    }

    // Which payment account opened it. A session reference is unique only
    // within one account, and two ISVs sharing one would each be able to
    // deliver the other's purchase.
    //
    // A checkout opened before this column existed is not the owner's — it is
    // one whose account nobody wrote down, and some of those are still waiting
    // for their money. Called the owner's, an ISV's customer pays, the webhook
    // arrives on the ISV's account, the intent is not found, and a purchase
    // that was perfectly well recorded becomes an unexplained payment. They are
    // marked instead, and adopted by the first payment that proves whose they
    // are.
    sqlx::query(
        "ALTER TABLE checkout_intents ADD COLUMN IF NOT EXISTS \
         provider_account VARCHAR(128)",
    )
    .execute(pool)
    .await?;
    sqlx::query(&format!(
        "UPDATE checkout_intents SET provider_account = '{LEGACY_PAYMENT_ACCOUNT}' \
          WHERE provider_account IS NULL"
    ))
    .execute(pool)
    .await?;
    sqlx::query("ALTER TABLE checkout_intents ALTER COLUMN provider_account SET DEFAULT '@owner'")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE checkout_intents ALTER COLUMN provider_account SET NOT NULL")
        .execute(pool)
        .await?;

    // One intent per (account, provider, session): a provider redelivers a
    // webhook, and two intents for one session would be two answers to one
    // question.
    //
    // **The replacement is created before the old one is dropped, and both are
    // named.** Dropping first leaves a window with no uniqueness at all, and
    // that window reopens on every single start-up — including the ones where
    // a second instance is starting beside this one. Named separately, the
    // create is a no-op the second time and the drop finds nothing.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_intents_account_session \
         ON checkout_intents(provider, provider_account, session_id) \
         WHERE session_id IS NOT NULL",
    )
    .execute(pool)
    .await?;
    // The first version had no `WHERE`. It is not wrong — Postgres treats two
    // NULLs as distinct, so sessionless intents never collided — but it indexes
    // rows that can never be looked up by it, and two indexes enforcing one rule
    // is one too many.
    for superseded in [
        "uq_checkout_intents_session",
        "uq_checkout_intents_attached_session",
    ] {
        sqlx::query(&format!("DROP INDEX IF EXISTS {superseded}"))
            .execute(pool)
            .await?;
    }

    // What an operator reads: money taken, nothing delivered, not yet refunded.
    //
    // Same ordering as above, and the first version is dropped after: it had no
    // `refunded_at` clause, so a settled debt stayed in it.
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_checkout_intents_open_debts \
         ON checkout_intents(status) \
         WHERE status = 'paid_unfulfilled' AND refunded_at IS NULL",
    )
    .execute(pool)
    .await?;
    sqlx::query("DROP INDEX IF EXISTS idx_checkout_intents_unfulfilled")
        .execute(pool)
        .await?;

    // A payment we took and cannot attribute to anything we sold.
    //
    // The refund queue is keyed on a checkout intent, so it can only hold a
    // purchase we recognise. A payment quoting a checkout that does not exist,
    // or one belonging to another provider, has no such row — and writing the
    // debt on the nearest intent would settle somebody else's purchase. It is
    // recorded here instead, keyed on the payment itself.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS payment_incidents (
            id UUID PRIMARY KEY,
            -- The provider that sent the payment and ITS id for the event, not
            -- whatever the payload claimed a checkout belonged to. This is the
            -- pair an operator types into a provider's dashboard.
            provider VARCHAR(32) NOT NULL,
            -- Which payment account it arrived from: an ISV's tenant, or
            -- `@owner` for the engine owner's own. Every identifier below is
            -- unique only WITHIN one account.
            provider_account VARCHAR(128) NOT NULL DEFAULT '@owner',
            event_id VARCHAR(255) NOT NULL,
            -- The checkout reference the payment named, if it named one.
            session_reference VARCHAR(255),
            -- The intent the payment pointed at. Recorded so an operator can
            -- see what it was aiming for; NEVER modified, because a payment
            -- that could not be matched to it says nothing about it.
            attempted_intent_id UUID,
            -- The provider's own identifier for the MONEY, when it states one:
            -- a payment intent, a transaction, a payment. Two events describing
            -- one payment carry the same value, which is what makes them one
            -- debt instead of two. NULL when the payload names no such thing —
            -- see the partial index below.
            payment_key VARCHAR(255),
            reason TEXT NOT NULL,
            resolved_at TIMESTAMP WITH TIME ZONE,
            resolution_reference VARCHAR(255),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_payment_incidents_open \
         ON payment_incidents(created_at) WHERE resolved_at IS NULL",
    )
    .execute(pool)
    .await?;

    // Present in the table above; added here for a database that created it
    // before the columns existed.
    sqlx::query("ALTER TABLE payment_incidents ADD COLUMN IF NOT EXISTS payment_key VARCHAR(255)")
        .execute(pool)
        .await?;
    sqlx::query(
        "ALTER TABLE payment_incidents ADD COLUMN IF NOT EXISTS \
         provider_account VARCHAR(128) NOT NULL DEFAULT '@owner'",
    )
    .execute(pool)
    .await?;

    // One debt per payment — but ONLY where the provider names the payment.
    //
    // The index is partial on purpose. A payload with no stable identifier gets
    // no key, and rows with no key are never merged: guessing that two such
    // payments are one is how a real second payment silently stops being owed.
    // Those rows are the ones a person has to look at.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_incidents_account_payment \
         ON payment_incidents(provider, provider_account, payment_key) \
         WHERE payment_key IS NOT NULL",
    )
    .execute(pool)
    .await?;
    sqlx::query("DROP INDEX IF EXISTS uq_payment_incidents_payment")
        .execute(pool)
        .await?;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_incidents_account_event \
         ON payment_incidents(provider, provider_account, event_id)",
    )
    .execute(pool)
    .await?;
    sqlx::query("DROP INDEX IF EXISTS uq_payment_incidents_event")
        .execute(pool)
        .await?;

    // Every event that reported the payment, not just the first.
    //
    // Merging two events into one debt must not lose either of them: an
    // operator matching our record against a provider's dashboard needs the id
    // of whichever event they are looking at.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS payment_incident_events (
            id UUID PRIMARY KEY,
            incident_id UUID NOT NULL REFERENCES payment_incidents(id) ON DELETE CASCADE,
            provider VARCHAR(32) NOT NULL,
            provider_account VARCHAR(128) NOT NULL DEFAULT '@owner',
            event_id VARCHAR(255) NOT NULL,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
        )
        "#,
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "ALTER TABLE payment_incident_events ADD COLUMN IF NOT EXISTS \
         provider_account VARCHAR(128) NOT NULL DEFAULT '@owner'",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_incident_events_account \
         ON payment_incident_events(provider, provider_account, event_id)",
    )
    .execute(pool)
    .await?;
    sqlx::query("DROP INDEX IF EXISTS uq_payment_incident_events")
        .execute(pool)
        .await?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_payment_incident_events_incident \
         ON payment_incident_events(incident_id)",
    )
    .execute(pool)
    .await?;

    // Which payment account a price belongs to.
    //
    // A price identifier is issued by one provider account. Two ISVs each
    // holding the same string — a Paystack plan code is short and chosen, not
    // random — would resolve each other's renewals: the invoice quotes a price,
    // the mapping answers with somebody else's product, and a customer is given
    // a licence for software they never bought.
    //
    // Rows written before this are `@legacy` and readable by any account.
    // Refusing them would leave every existing renewal resolving nothing, which
    // stops paying customers' subscriptions instead of protecting them.
    //
    // **Walked from the shared list, not typed again.** This block used to
    // carry its own copy of the five table names, sitting a few lines above a
    // loop over `PROVIDER_MAPPING_TABLES` that reads the column it adds. The
    // sixth provider was added to the shared list and not to the copy, so its
    // table joined the dedupe without the column the dedupe compares — and the
    // engine refused to start with `column a.provider_account does not exist`.
    // That is precisely the failure the header comment on `PROVIDER_CONFIG_TABLES`
    // describes, reproduced on the first provider added after it was written.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS provider_account VARCHAR(128)"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "UPDATE {table} SET provider_account = '{LEGACY_PAYMENT_ACCOUNT}' \
              WHERE provider_account IS NULL"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ALTER COLUMN provider_account SET DEFAULT '@owner'"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ALTER COLUMN provider_account SET NOT NULL"
        ))
        .execute(pool)
        .await?;
    }

    // Which payment account funds a licence.
    //
    // A subscription reference and a purchase reference are the provider's, and
    // the provider is one account's. Two ISVs can hold the same string, and a
    // cancellation or a chargeback matching on it alone reaches the other one's
    // customer — cutting off software somebody is still paying for, or
    // revoking a licence nobody refunded.
    //
    // Rows written before this are `@legacy`: unknown, not the owner's. Reads
    // accept them whatever account asks, because refusing would stop an old
    // subscription's cancellation from reaching anything at all — a customer
    // who cancels and keeps working software is the worse failure.
    for table in ["license_subscriptions", "license_purchases"] {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS provider_account VARCHAR(128)"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "UPDATE {table} SET provider_account = '{LEGACY_PAYMENT_ACCOUNT}' \
              WHERE provider_account IS NULL"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ALTER COLUMN provider_account SET DEFAULT '@owner'"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ALTER COLUMN provider_account SET NOT NULL"
        ))
        .execute(pool)
        .await?;
    }

    Ok(())
}

/// Which provider account a configuration row, a price and a licence belong to, and the offer a price sells.
async fn migrate_provider_accounts_and_offers(pool: &Pool<Postgres>) -> Result<()> {
    // ── Which provider account a configuration row actually holds ───────
    //
    // The engine knows WHOSE credentials a row carries, and nothing recorded
    // what the provider calls that account. So a catalogue run could create
    // prices in one account while writing mapping rows that claim another, and
    // no later read could tell: both halves are internally consistent, and the
    // only symptom is a checkout looking for a price that is not there.
    //
    // Written the first time a credential is used and compared on every run
    // after. NULL means "not yet seen", which is the state every existing row
    // starts in.
    for table in PROVIDER_CONFIG_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS provider_account_id VARCHAR(255)"
        ))
        .execute(pool)
        .await?;
    }

    // ── An offer is what a price sells, and a plan may be in several ────
    //
    // **The uniqueness rule treated a member plan as the offer, and a plan can
    // be in more than one.** `bundles.toml` sells `nazelo` three ways beside
    // itself — inside `nazelo-policy`, `nazelo-evidence` and `nazelo-trust` —
    // so the nazelo plan needs FOUR current rows at one cadence, and
    // `idx_stripe_mappings_current_v4` allowed exactly one. The other three
    // inserts were swallowed by `ON CONFLICT DO NOTHING`: whichever offer was
    // provisioned first won, and a customer who bought a bundle received the
    // licences of its other members and not the one they came for.
    //
    // `offer_product_id` says WHICH offer a row belongs to: the container
    // product for a bundle member, the product itself for a standalone. So
    // "one current price per plan per cadence" becomes "one per plan per
    // cadence PER OFFER", which is the rule that was meant all along.
    //
    // Backfilled with `product_id`, because every row written before this was
    // its own standalone offer — the only kind the old rule could express.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        sqlx::query(&format!(
            "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS offer_product_id UUID"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "UPDATE {table} SET offer_product_id = product_id WHERE offer_product_id IS NULL"
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "ALTER TABLE {table} ALTER COLUMN offer_product_id SET NOT NULL"
        ))
        .execute(pool)
        .await?;
        // The reverse lookup answers "what did this price buy" and is keyed on
        // the price; this index is for the forward one, which now asks per
        // offer.
        sqlx::query(&format!(
            "CREATE INDEX IF NOT EXISTS idx_{table}_offer ON {table} (offer_product_id)"
        ))
        .execute(pool)
        .await?;
    }

    // ── Price identity is per account ───────────────────────────────────
    //
    // A provider-local price id is unique WITHIN a payment account and nowhere
    // else. Stripe generates them, but Paystack plan codes and our own Mollie
    // identifiers are chosen by hand, and `standard-monthly` is a name two ISVs
    // will both pick. Every uniqueness rule that spanned accounts therefore
    // made one seller's ordinary choice break the other's shop:
    //
    //   * `({price}, product_id)` — a product belongs to one seller, so this
    //     one never actually collided. Qualified anyway, because it is the
    //     arbiter `supersede_stripe_price_mapping_for` names, and an arbiter
    //     that omits a column the index carries is a 42P10 at run time.
    //   * `idx_stripe_mappings_current_v3` — this one collided in normal use.
    //     Two sellers offering the same plan at the same cadence are two
    //     legitimate current rows, and v3 admitted only the first; the second
    //     seller's mapping insert was swallowed by `ON CONFLICT DO NOTHING` and
    //     they were told their price was already mapped.
    //
    // Created here rather than beside their siblings above because the column
    // they use does not exist until this point in the run.
    for (table, id_col, _) in PROVIDER_MAPPING_TABLES {
        // Duplicates that only the wider rule allows must go before the narrow
        // index can be built. Same shape as the dedupe above, one column wider.
        sqlx::query(&format!(
            "DELETE FROM {t} a USING {t} b \
              WHERE a.ctid < b.ctid AND a.{c} = b.{c} AND a.product_id = b.product_id \
                AND a.provider_account = b.provider_account",
            t = table,
            c = id_col
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "DROP INDEX IF EXISTS idx_{t}_{c}_product_unique",
            t = table,
            c = id_col
        ))
        .execute(pool)
        .await?;
        sqlx::query(&format!(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_{t}_{c}_account_unique \
               ON {t} ({c}, product_id, provider_account)",
            t = table,
            c = id_col
        ))
        .execute(pool)
        .await?;
    }
    sqlx::query("DROP INDEX IF EXISTS idx_stripe_mappings_current_v3")
        .execute(pool)
        .await?;
    // v4 keyed the rule on the member plan, so a plan could be current in one
    // offer only — see the note above. Dropped, not kept alongside: with it in
    // place the second offer's row still cannot exist.
    sqlx::query("DROP INDEX IF EXISTS idx_stripe_mappings_current_v4")
        .execute(pool)
        .await?;
    // COALESCE on the two nullable columns, because a UNIQUE index treats two
    // NULLs as distinct: without it every prepaid row (which has no cadence)
    // would collide with nothing at all and the ambiguity would be back.
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_stripe_mappings_current_v5 \
         ON stripe_product_mappings \
            (provider_account, offer_product_id, plan_id, \
             COALESCE(billing_interval, ''), one_off, COALESCE(duration_days, 0)) \
         WHERE is_current AND plan_id IS NOT NULL",
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Derive the payment account of rows written before accounts existed; quarantine what cannot be derived rather than guessing.
async fn migrate_legacy_account_scope(pool: &Pool<Postgres>) -> Result<()> {
    // ── Legacy account scope: derived where it can be, quarantined otherwise ──
    //
    // The two blocks above stamped every pre-accounts row `@legacy`, and the
    // reads accepted `@legacy` from ANY account so that old renewals and old
    // cancellations kept working. Read from the other side, that made every
    // legacy row a wildcard: an ISV who quotes a legacy price id, subscription
    // reference or payment reference on their own account is answered with
    // somebody else's product or licence — minting a licence they never sold,
    // or suspending and revoking a customer who is not theirs. None of those
    // references is random; a Paystack plan code is chosen by hand.
    //
    // So the scope is DERIVED instead. A price mapping and a licence both name
    // a product, a product names the tenant that sells it, and that tenant's
    // configuration names the account that collects for it — which is exactly
    // what `payment_account_for_product` computes at run time. Deriving it here
    // gives the old rows the same answer the engine would give today, without
    // letting anyone else act on them meanwhile.
    //
    // What cannot be derived is QUARANTINED, not guessed: `@unreconciled`
    // matches no account, so the row is inert until an operator says whose it
    // is. Calling it the owner's would attribute somebody's historical sale to
    // us, which is the same error facing the other way.
    let unreconciled = crate::models::UNRECONCILED_PAYMENT_ACCOUNT;

    // Mappings are CURRENT configuration, so today's answer is the right one:
    // the price is on sale now, for whoever owns the product now.
    for (table, _, _) in PROVIDER_MAPPING_TABLES {
        // **Derived, not listed.** `<provider>_product_mappings` pairs with
        // `<provider>_config` by construction, and the previous match had an
        // `unreachable!()` arm — so a sixth provider would not have failed a
        // query, it would have PANICKED the engine on boot.
        let config_table = table
            .strip_suffix("_product_mappings")
            .map(|provider| format!("{provider}_config"))
            .expect("a provider mapping table is named <provider>_product_mappings");
        debug_assert!(
            PROVIDER_CONFIG_TABLES.contains(&config_table.as_str()),
            "{config_table} is not a known provider configuration table"
        );
        // COALESCE, not a join that drops rows: an owner tenant with no
        // configuration of its own sells through us, and `@owner` is the
        // derived answer rather than a missing one.
        sqlx::query(&format!(
            "UPDATE {table} m SET provider_account = COALESCE(c.tenant_id, '@owner') \
               FROM products p \
               LEFT JOIN {config_table} c ON c.tenant_id = p.tenant_id \
              WHERE m.product_id = p.id \
                AND m.provider_account = '{LEGACY_PAYMENT_ACCOUNT}' \
                AND p.tenant_id IS NOT NULL"
        ))
        .execute(pool)
        .await?;
        // Whatever is left names no product we can find an owner for.
        let stranded = sqlx::query(&format!(
            "UPDATE {table} SET provider_account = '{unreconciled}' \
              WHERE provider_account = '{LEGACY_PAYMENT_ACCOUNT}'"
        ))
        .execute(pool)
        .await?;
        if stranded.rows_affected() > 0 {
            warn!(
                "{} price mapping(s) in {} have no derivable payment account and were \
                 quarantined as {}. They sell nothing until an operator sets their \
                 provider_account by hand.",
                stranded.rows_affected(),
                table,
                unreconciled
            );
        }
    }

    // Linkages are HISTORY: which account actually took the money, once. Today's
    // configuration answers that only where it cannot have changed since.
    //
    //   * the product's owner has no configuration of its own → we collected,
    //     then and now. `@owner` is certain.
    //   * the owner's configuration is OLDER than the linkage → they held
    //     credentials when the payment landed, so it settled with them.
    //   * the owner's configuration is NEWER than the linkage → the payment
    //     predates their credentials, so `@owner` collected it; but a row that
    //     was deleted and re-created carries a new `created_at` and would read
    //     the same way. Not certain, so quarantined.
    //
    // A licence names who BOUGHT, so the seller is reached through the product,
    // never through `licenses.tenant_id`.
    for table in ["license_subscriptions", "license_purchases"] {
        for config_table in [
            "stripe_config",
            "paddle_config",
            "mollie_config",
            "flutterwave_config",
            "paypal_config",
        ] {
            let provider = config_table.trim_end_matches("_config");
            // Scoped by the row's OWN provider: a Stripe linkage must not be
            // given the account from somebody's Paddle configuration.
            //
            // Correlated subqueries, not a `FROM ... JOIN`: Postgres will not
            // let a join condition inside `UPDATE ... FROM` reference the target
            // row, and the `created_at` comparison has to.
            sqlx::query(&format!(
                "UPDATE {table} s SET provider_account = COALESCE( \
                     (SELECT c.tenant_id FROM {config_table} c \
                        JOIN licenses l ON l.id = s.license_id \
                        JOIN products p ON p.id = l.product_id \
                       WHERE c.tenant_id = p.tenant_id \
                         AND c.created_at <= s.created_at), \
                     '@owner') \
                  WHERE s.provider_account = '{LEGACY_PAYMENT_ACCOUNT}' \
                    AND LOWER(s.provider) = $1 \
                    AND EXISTS ( \
                          SELECT 1 FROM licenses l \
                            JOIN products p ON p.id = l.product_id \
                           WHERE l.id = s.license_id AND p.tenant_id IS NOT NULL) \
                    AND NOT EXISTS ( \
                          SELECT 1 FROM licenses l \
                            JOIN products p ON p.id = l.product_id \
                            JOIN {config_table} later ON later.tenant_id = p.tenant_id \
                           WHERE l.id = s.license_id \
                             AND later.created_at > s.created_at)"
            ))
            .bind(provider)
            .execute(pool)
            .await?;
        }
        let stranded = sqlx::query(&format!(
            "UPDATE {table} SET provider_account = '{unreconciled}' \
              WHERE provider_account = '{LEGACY_PAYMENT_ACCOUNT}'"
        ))
        .execute(pool)
        .await?;
        if stranded.rows_affected() > 0 {
            warn!(
                "{} row(s) in {} have no derivable payment account and were quarantined \
                 as {}. A renewal, cancellation or reversal for them reaches nothing \
                 until an operator sets their provider_account by hand.",
                stranded.rows_affected(),
                table,
                unreconciled
            );
        }
    }

    Ok(())
}

/// Create the database-written licence trail: schema, table, trigger.
///
/// Lives in its own schema rather than in `public`. The restricted application
/// role is granted `SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA
/// public`, plus default privileges for tables created later — so a trail
/// placed in `public` would inherit them and the application could erase it.
/// Measured before it was moved: `DELETE 4`. Without `USAGE` on this schema
/// the application cannot read, write, or name the table.
///
/// See scripts/sql/README.md for the restricted role, which stays a manual
/// step: it needs a password, and a migration must not choose one.
async fn run_license_db_audit_migration(pool: &Pool<Postgres>) -> Result<()> {
    // Deleting a licence used to delete its own application trail:
    // `license_audit_log.license_id` was ON DELETE CASCADE. Keep the rows and
    // drop the link instead.
    sqlx::query(
        "ALTER TABLE license_audit_log \
         DROP CONSTRAINT IF EXISTS validation_logs_license_id_fkey",
    )
    .execute(pool)
    .await?;
    sqlx::query(
        "ALTER TABLE license_audit_log \
         ADD CONSTRAINT validation_logs_license_id_fkey \
         FOREIGN KEY (license_id) REFERENCES licenses(id) ON DELETE SET NULL",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE SCHEMA IF NOT EXISTS audit")
        .execute(pool)
        .await?;
    sqlx::query("REVOKE ALL ON SCHEMA audit FROM PUBLIC")
        .execute(pool)
        .await?;

    // No foreign key to `licenses`, deliberately: a record that disappears
    // with the row it describes is not a record.
    sqlx::query(
        r#"
        CREATE TABLE IF NOT EXISTS audit.license_db_audit (
            id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            occurred_at      timestamptz NOT NULL DEFAULT now(),
            operation        text        NOT NULL,
            license_id       uuid,
            tenant_id        varchar(255),
            product_id       uuid,
            db_user          text        NOT NULL,
            application_name text,
            client_addr      inet,
            key_fingerprint  varchar(64),
            before_state     jsonb,
            after_state      jsonb
        )
        "#,
    )
    .execute(pool)
    .await?;

    for stmt in [
        "CREATE INDEX IF NOT EXISTS idx_license_db_audit_time \
             ON audit.license_db_audit (occurred_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_license_db_audit_license \
             ON audit.license_db_audit (license_id, occurred_at DESC)",
        "REVOKE ALL ON audit.license_db_audit FROM PUBLIC",
    ] {
        sqlx::query(stmt).execute(pool).await?;
    }

    // SECURITY DEFINER so the writing role needs no privilege of its own, with
    // a pinned search_path — a SECURITY DEFINER function whose search_path is
    // free can be hijacked by a schema an attacker controls.
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION sawabona_audit_license_change()
        RETURNS trigger
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, audit, pg_temp
        AS $fn$
        DECLARE
            v_row    licenses%ROWTYPE;
            v_before jsonb;
            v_after  jsonb;
        BEGIN
            IF TG_OP = 'DELETE' THEN
                v_row    := OLD;
                v_before := to_jsonb(OLD) - 'key_hash';
                v_after  := NULL;
            ELSIF TG_OP = 'UPDATE' THEN
                v_row    := NEW;
                v_before := to_jsonb(OLD) - 'key_hash';
                v_after  := to_jsonb(NEW) - 'key_hash';
            ELSE
                v_row    := NEW;
                v_before := NULL;
                v_after  := to_jsonb(NEW) - 'key_hash';
            END IF;

            INSERT INTO audit.license_db_audit (
                operation, license_id, tenant_id, product_id,
                db_user, application_name, client_addr,
                key_fingerprint, before_state, after_state
            ) VALUES (
                TG_OP, v_row.id, v_row.tenant_id, v_row.product_id,
                -- session_user is the account that actually connected;
                -- `SET ROLE` changes current_user, never session_user.
                session_user,
                current_setting('application_name', true),
                (SELECT client_addr FROM pg_stat_activity WHERE pid = pg_backend_pid()),
                left(v_row.key_hash, 16),
                v_before, v_after
            );
            RETURN NULL;
        END
        $fn$
        "#,
    )
    .execute(pool)
    .await?;

    sqlx::query("REVOKE ALL ON FUNCTION sawabona_audit_license_change() FROM PUBLIC")
        .execute(pool)
        .await?;

    // `UPDATE OF <columns>`: only the columns that carry a commercial
    // consequence fire it. The activation counter moves on every client start;
    // auditing that would drown the trail and teach nothing.
    sqlx::query("DROP TRIGGER IF EXISTS trg_audit_license_change ON licenses")
        .execute(pool)
        .await?;
    sqlx::query(
        r#"
        CREATE TRIGGER trg_audit_license_change
            AFTER INSERT
               OR DELETE
               OR UPDATE OF status, key_hash, expires_at, plan_id, max_activations,
                            product_id, tenant_id
            ON licenses
            FOR EACH ROW
            EXECUTE FUNCTION sawabona_audit_license_change()
        "#,
    )
    .execute(pool)
    .await?;

    info!("License database-audit trail is installed");
    Ok(())
}

/// Drop the two Square tables — but only while they are empty.
///
/// Square never had a checkout path, so nothing could write a mapping and no
/// deployment should hold a row. That is a claim about every install, not just
/// the ones inspected, so it is checked rather than assumed: a non-empty table
/// leaves the drop undone and says so, loudly, instead of destroying the one
/// deployment that disproves the claim.
async fn drop_retired_square_tables(pool: &Pool<Postgres>) -> Result<()> {
    // Child first: `square_product_mappings` references `products`.
    for table in ["square_product_mappings", "square_config"] {
        let rows: Option<i64> = sqlx::query_scalar(&format!("SELECT count(*) FROM {table}"))
            .fetch_optional(pool)
            .await
            .unwrap_or(None);

        match rows {
            // Absent already (fresh install, or a previous boot dropped it).
            None => continue,
            Some(0) => {
                sqlx::query(&format!("DROP TABLE IF EXISTS {table}"))
                    .execute(pool)
                    .await?;
                info!("Dropped retired table {}", table);
            }
            Some(n) => {
                warn!(
                    "Table {} still holds {} row(s); leaving it in place. \
                     Square is no longer a supported provider — export what you \
                     need, then drop the table by hand.",
                    table, n
                );
            }
        }
    }
    Ok(())
}

/// Marker written over a legacy raw payload. Kept distinct from
/// `minimal-v1` (a projection taken at ingest, whose refs are trustworthy)
/// so an operator can tell "we never stored this" from "we redacted this".
const REDACTED_PAYLOAD: &str = r#"{"schema":"redacted-v1"}"#;

/// Overwrite raw provider payloads captured before PII minimisation.
///
/// Discriminator: every payload this codebase writes carries a top-level
/// `schema` key (`minimal-v1`, `cipher-v1`, …); no provider's own event
/// envelope does — Stripe, Paddle, PayPal and Flutterwave all use
/// `id`/`event_id` + `type`/`event_type` + `data`. So "no schema key" means
/// "written by the old code path", and the scrub is idempotent: once redacted,
/// a row has a schema key and is never revisited.
///
/// What survives is what the fulfillment state machine and the idempotency
/// gate actually need: provider, event id, event type, subscription id,
/// business key, status. `customer_id` is cleared with the payload — it is the
/// provider's customer handle, it was never part of any idempotency key (the
/// business key is deliberately built from the PURCHASE, never the customer),
/// and customer↔tenant identity belongs to the SaaS layer.
async fn redact_legacy_webhook_payloads(pool: &Pool<Postgres>) -> Result<()> {
    // `webhook_event_logs` — the durable fulfillment log, kept indefinitely.
    let logs = sqlx::query(
        "UPDATE webhook_event_logs \
            SET payload = $1::jsonb, customer_id = NULL \
          WHERE NOT (payload ? 'schema')",
    )
    .bind(REDACTED_PAYLOAD)
    .execute(pool)
    .await?
    .rows_affected();

    // `failed_webhook_events` — the dead letter. New rows store the raw
    // payload ENCRYPTED (`cipher-v1`); pre-existing ones hold it in clear and
    // cannot be encrypted retroactively in SQL. They are unparseable-payload
    // failures, so their replay value is low and does not justify leaving
    // customer data in the clear.
    let dead = sqlx::query(
        "UPDATE failed_webhook_events \
            SET payload = $1::jsonb \
          WHERE NOT (payload ? 'schema')",
    )
    .bind(REDACTED_PAYLOAD)
    .execute(pool)
    .await?
    .rows_affected();

    if logs > 0 || dead > 0 {
        warn!(
            webhook_event_logs = logs,
            failed_webhook_events = dead,
            "Redacted raw payment payloads captured before PII minimisation"
        );
    }
    Ok(())
}

/// Per-table description used by `clear_legacy_provider_secrets`.
struct LegacyScan {
    table: &'static str,
    secret_column: &'static str,
}

/// Delete provider-config rows whose encrypted-secret column is not in
/// the canonical `base64(serde_json(Cipher))` format. Logs one WARN per
/// row removed so operators know to re-configure that provider.
/// Give every product a key code the API would also accept.
///
/// Two populations, one rule:
///
/// * `key_slug IS NULL` — never had one; derive it from the slug;
/// * `key_slug` present but invalid — written by an older rule; replace it.
///
/// Reported per row at WARN when a value CHANGES, because the segment a future
/// key carries is a customer-visible thing and an operator should be able to
/// see when it moved. A run with nothing to fix says nothing.
async fn repair_product_key_slugs(pool: &Pool<Postgres>) -> Result<()> {
    use crate::key_generation::{derive_key_slug, is_valid_key_slug};
    use tracing::debug;
    use uuid::Uuid;

    // Only the products that mint keys. One that sells a usage right has no
    // key to carry a segment, and its empty code is the right value rather
    // than a value to repair — repairing it wrote a phantom code and a WARN at
    // every boot, about a customer-visible string no customer will ever see.
    //
    // `issues_key` is read defensively: this runs inside the migration
    // sequence, and the column arrives in a later step on a database being
    // upgraded from before it existed.
    let has_issues_key: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
         WHERE table_name = 'products' AND column_name = 'issues_key')",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(false);
    let query = if has_issues_key {
        "SELECT id, slug, key_slug FROM products WHERE issues_key"
    } else {
        "SELECT id, slug, key_slug FROM products"
    };
    let rows: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(query).fetch_all(pool).await?;

    let mut repaired = 0usize;
    for (id, slug, current) in rows {
        if let Some(code) = current.as_deref() {
            if is_valid_key_slug(code) {
                continue;
            }
        }
        let derived = derive_key_slug(&slug);
        sqlx::query("UPDATE products SET key_slug = $2 WHERE id = $1")
            .bind(id)
            .bind(&derived)
            .execute(pool)
            .await?;
        match current {
            Some(was) => warn!(
                product = %slug,
                was = %was,
                now = %derived,
                "product key code was not one this engine would accept; repaired. \
                 Keys already issued keep their own segment and stay valid."
            ),
            None => debug!(product = %slug, now = %derived, "product key code derived"),
        }
        repaired += 1;
    }
    if repaired > 0 {
        warn!(count = repaired, "product key codes normalised");
    }
    Ok(())
}

async fn clear_legacy_provider_secrets(pool: &Pool<Postgres>) -> Result<()> {
    let scans = [
        LegacyScan {
            table: "stripe_config",
            secret_column: "secret_key_encrypted",
        },
        LegacyScan {
            table: "flutterwave_config",
            secret_column: "secret_key_encrypted",
        },
        LegacyScan {
            table: "paypal_config",
            secret_column: "secret_key_encrypted",
        },
        LegacyScan {
            table: "paddle_config",
            secret_column: "secret_key_encrypted",
        },
        LegacyScan {
            table: "mollie_config",
            secret_column: "secret_key_encrypted",
        },
    ];

    let mut total_cleared = 0usize;
    for scan in scans {
        // `format!` is safe here: `table` and `secret_column` are
        // compile-time string literals controlled by this module, not
        // user input.
        let select_sql = format!(
            "SELECT id::text, {col} FROM {tbl}",
            col = scan.secret_column,
            tbl = scan.table,
        );
        let rows: Vec<(String, String)> = sqlx::query_as(&select_sql).fetch_all(pool).await?;

        let mut legacy_ids: Vec<String> = Vec::new();
        for (id, encrypted) in rows {
            if decode_encrypted_secret(&encrypted).is_err() {
                legacy_ids.push(id);
            }
        }

        if legacy_ids.is_empty() {
            continue;
        }

        warn!(
            table = scan.table,
            count = legacy_ids.len(),
            "Blanking legacy-format payment-provider secrets; operator must re-enter secret via admin API"
        );
        for id in &legacy_ids {
            warn!(table = scan.table, row_id = %id, "legacy provider secret cleared");
        }

        // **The secret goes, the ROW stays.**
        //
        // This used to DELETE, and deleting takes the tenant's identity with
        // the secret. Everything that answers "whose account is this?" reads
        // these rows: the account resolver, and the migration that gives the
        // pre-accounts licence linkages a real account. With the row gone, an
        // ISV's own history is derived as the ENGINE OWNER's — we are recorded
        // as having collected money that settled with them — and nothing says
        // so, because from here on there is no trace that the tenant ever had
        // an account.
        //
        // Blanking is just as closed: `config_from_row` refuses an empty
        // secret, so nothing can be signed or charged until an operator
        // re-enters one. The difference is that the engine still knows the
        // address belongs to somebody, and answers "configuration broken"
        // rather than "no such tenant".
        let blank_sql = format!(
            "UPDATE {tbl} SET {col} = '' WHERE id::text = ANY($1)",
            tbl = scan.table,
            col = scan.secret_column,
        );
        sqlx::query(&blank_sql)
            .bind(&legacy_ids)
            .execute(pool)
            .await?;

        total_cleared += legacy_ids.len();
    }

    if total_cleared > 0 {
        warn!(
            count = total_cleared,
            "Legacy payment-provider secrets cleared during migration; the rows were KEPT so each tenant's account is still known. Re-configure affected providers via POST /admin/payments/providers/{{name}}"
        );
    }
    Ok(())
}
