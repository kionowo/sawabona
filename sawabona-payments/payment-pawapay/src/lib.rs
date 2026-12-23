//! pawaPay payment provider plugin for sawabona.
//!
//! Mobile money in twenty African markets. Two things set it apart from every
//! other provider here, and both are load-bearing:
//!
//! * it has **no price objects** — a payment is opened with an amount and a
//!   currency, so the figure comes from our own catalogue;
//! * it has **no subscriptions** — a wallet cannot be charged again without its
//!   owner approving on their phone, so everything sold through it is a period
//!   paid once up front.

mod factory;
mod provider;
mod signature;

pub use factory::PawaPayProviderFactory;
pub use provider::PawaPayProvider;
