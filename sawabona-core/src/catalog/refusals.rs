//! Why the engine refuses to remove something from a catalogue.
//!
//! A product, a plan and a price can be created, and until these existed none
//! of them could be removed: the answer to "delete this" was `is_active =
//! false`, which leaves the row for ever. That is two problems, not one. An
//! operator correcting a mistake cannot; and anybody who may create can grow
//! our tables without bound, since nothing they add can ever be taken back.
//!
//! A refusal here is one a caller can act on, so each carries a code that is
//! never reworded — the prose may be. The codes are published in
//! `docs/reference/REFUSAL-CODES.md`, and
//! `sawabona-api/tests/refusal_codes_are_published.rs` fails the build when one
//! is raised and not written down.

/// Licences, usage rights or price mappings still point at this plan.
///
/// Never a licence's own deletion: a licence is the record of something that
/// was sold, and it outlives the plan it was sold on. So a plan that has ever
/// been bought is not deletable, and the honest answer is to say what holds it
/// rather than to cascade through the evidence.
pub const PLAN_IN_USE: &str = "plan_in_use";

/// Licences, plans or price mappings still point at this product.
pub const PRODUCT_IN_USE: &str = "product_in_use";

/// This price is still on sale, so removing it would take an offer off the
/// catalogue without putting anything in its place.
///
/// Two ways to stop offering it, and the difference is whether something
/// replaces it. REPLACING a tariff is `PUT`, which installs the new price and
/// retires the old in one transaction. WITHDRAWING one — "we no longer sell
/// through this provider" — is `PATCH`, which retires it and puts nothing in
/// its place. Deletion is for a mapping that is already retired either way.
///
/// This refusal named only the first for a while, so withdrawing a provider
/// had no expression at all: the only supported way to retire a price was to
/// map a replacement at the same provider, which is absurd when the point is
/// to stop using it.
pub const PRICE_STILL_SELLABLE: &str = "price_still_sellable";

/// Somebody is still paying through this provider on this product, so a
/// renewal could yet arrive quoting a retired price.
///
/// A renewal resolves through the mapping of the price it was bought at, not
/// the current one. Delete that row and the subscriber's licence quietly stops
/// being extended — no error anywhere, just an expiry nobody caused.
pub const PRICE_STILL_RENEWING: &str = "price_still_renewing";

/// This product already holds as many plans as the engine will keep.
///
/// The cap existed, and it was checked where a catalogue SNAPSHOT is built —
/// so creating past it was allowed and the consequence was a snapshot that
/// refused to build, which is a product nobody can sell through. Checked at
/// creation now, where it can still be acted on.
pub const CATALOGUE_FULL: &str = "catalogue_full";
