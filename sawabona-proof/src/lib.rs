//! Sawabona geometric-proof kernel.
//!
//! This crate is the single, self-contained implementation of the geometric
//! challenge-response proof protocol:
//!
//! - [`crypto`] — the WASM-safe cryptographic primitives the protocol needs
//!   (SHA-256, HMAC-SHA256, HKDF, constant-time compare). Field-level
//!   encryption (Fernet/AES-GCM) deliberately lives in `sawabona-core`, not
//!   here, so the kernel stays small and portable.
//! - [`geometry`] — 2D figures, primitives and transforms.
//! - [`targets`] — figure collections (target sets) the protocol selects from.
//! - [`proof`] — figure selection, descriptor-bound key derivation, seeded tile
//!   building, canonical GPV extraction and HMAC proof compute/verify.
//!
//! It has **no database and no server dependencies**, so it compiles unchanged
//! to native (the `sawabona-core` server + the Rust SDK), to a PyO3 extension
//! (the Python SDK via maturin) and to `wasm32` (the TypeScript SDK). Every SDK
//! therefore shares one implementation and stays byte-identical.

pub mod crypto;
pub mod geometry;
pub mod proof;
pub mod targets;
