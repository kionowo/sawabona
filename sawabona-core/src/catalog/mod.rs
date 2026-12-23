//! Catalog snapshot — signed export of the product/plan catalog.
//!
//! Sawabona is the authoritative store for the product/plan catalog
//! (one row per product slug, plans referencing it).  Consumer
//! gateways need to read this catalog at boot to know which plans
//! exist and what their metadata is.
//!
//! Pulling the catalog over the wire at every boot is fragile: any
//! transient network glitch crashes the gateway lifespan and the
//! gateway becomes unable to serve traffic until Sawabona is reachable
//! again.  Worse, customers who self-host (Sovereignty tier on-premise,
//! air-gapped deployments) may not have any path back to the central
//! Sawabona at all.
//!
//! The catalog snapshot solves both problems at once:
//!
//! * Sawabona exposes ``GET /api/v1/products/{slug}/catalog-snapshot``
//!   which returns the *signed* current catalog.  The signature is
//!   Ed25519 over a canonical JSON encoding of the payload.
//! * Every gateway image embeds (a) the latest snapshot at build time
//!   and (b) Sawabona's public key as a static file.  At boot the
//!   gateway tries the live endpoint first; on any failure (network
//!   down, expired token, signature mismatch, schema_version too new)
//!   it falls back to the embedded copy.
//! * Air-gapped deployments simply never set the live URL; the
//!   embedded copy is the only source.
//!
//! The signature contract is what makes this safe across deployment
//! topologies: even if the snapshot is served by a third-party CDN or
//! shipped through an untrusted channel, every gateway with the
//! correct embedded public key rejects any forgery.

pub mod entitlement;
pub mod refusals;
pub mod snapshot;

pub use entitlement::{
    build_entitlement_claims, build_package_entitlement_claims, license_key_digest,
    sign_entitlement, sign_package_entitlement, verify_entitlement, verify_package_entitlement,
    EntitlementClaims, PackageEntitlementClaims, SignedEntitlement, DEFAULT_SIGNING_KEY_ID,
    ENTITLEMENT_SCHEMA_VERSION, ENTITLEMENT_TOKEN_TYPE, PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS,
    PACKAGE_ENTITLEMENT_TOKEN_TYPE,
};
pub use snapshot::{
    build_snapshot, public_key_b64_from_seed, sign_payload_bytes, sign_snapshot,
    signing_key_from_b64, verify_snapshot, CatalogSnapshot, PlanEntry, SignedSnapshot,
    SnapshotError, SIGNED_PAYLOAD_SCHEMA_VERSION,
};
