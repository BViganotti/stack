//! Stack simulation: deterministic event loop, hosts, routers, traces and
//! metrics.

pub mod error;
pub mod apps;
pub mod event;
pub mod host;
pub mod ids;
pub mod impairment;
pub mod metrics;
pub mod prng;
pub mod simulation;
pub mod topology;
pub mod trace;

pub use error::{SimError, SimResult};
pub use apps::{
    ClientPhase, ClientStatus, LeaseSnapshot, TransferResult, DEMO_FILE, DEMO_FILE_DNS,
};
pub use event::EventQueue;
pub use host::{Host, HostConfig, HostOutput, HostTrace, Interface, OutFrame};
pub use ids::{LinkId, NodeId};
pub use impairment::{DropReason, LinkRuntime, TxPlan};
pub use metrics::Metrics;
pub use prng::Rng;
pub use simulation::{RunState, Simulation};
pub use topology::{InterfaceConfig, InterfaceRef, LinkSpec, NodeConfig, NodeKind, Topology};
pub use trace::{PacketDigest, TraceEvent, TraceKind, TraceLog};
