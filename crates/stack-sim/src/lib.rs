//! Stack simulation: deterministic event loop, hosts, routers, traces and
//! metrics.

pub mod event;
pub mod ids;
pub mod impairment;
pub mod prng;

pub use event::EventQueue;
pub use ids::{LinkId, NodeId};
pub use impairment::{DropReason, LinkRuntime, TxPlan};
pub use prng::Rng;
