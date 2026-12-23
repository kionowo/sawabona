//! Stripe payment provider plugin for sawabona
//!
//! This crate provides a Stripe payment provider implementation that can be
//! registered with sawabona-core at runtime.
//!
//! # Example
//!
//! ```ignore
//! use sawabona_payment_stripe::StripeProviderFactory;
//! use sawabona_core::services::payments::get_provider_registry;
//! use std::sync::Arc;
//!
//! let mut registry = get_provider_registry();
//! registry.register(Arc::new(StripeProviderFactory));
//! ```

mod factory;
mod provider;

pub use factory::StripeProviderFactory;
pub use provider::StripeProvider;
