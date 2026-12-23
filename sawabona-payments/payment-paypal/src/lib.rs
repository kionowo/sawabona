//! PayPal provider for Sawabona.
//!
//! Registered through [`factory::register`], like every other provider: the
//! engine knows the name, this crate knows the API.

pub mod factory;
pub mod provider;

pub use factory::PayPalProviderFactory;
pub use provider::PayPalProvider;
