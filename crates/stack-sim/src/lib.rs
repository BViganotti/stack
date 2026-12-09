//! Stack simulation: deterministic event loop, hosts, routers, traces and
//! metrics.

pub mod event;
pub mod prng;

pub use event::EventQueue;
pub use prng::Rng;
