//! Simulation errors.

use crate::ids::NodeId;
use stack_app::error::AppError;
use stack_ip::error::IpError;
use stack_link::error::LinkError;
use stack_tcp::error::TcpError;
use std::fmt;

/// Errors produced while building or running a simulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SimError {
    /// Scenario/topology invariant was violated.
    InvalidTopology(&'static str),
    /// Node/link/interface lookup failed.
    NotFound,
    /// A bounded simulator resource was exhausted.
    CapacityExceeded,
    /// Invalid scenario argument.
    InvalidArgument,
    /// Operation invalid for the current run state.
    InvalidState,
    /// Link layer error.
    Link(LinkError),
    /// IP layer error.
    Ip(IpError),
    /// TCP error.
    Tcp(TcpError),
    /// Application error.
    App(AppError),
    /// A node reference was malformed.
    BadNode(NodeId),
    /// Scenario JSON/script failed to parse.
    BadScenario(&'static str),
}

impl fmt::Display for SimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTopology(msg) => write!(f, "invalid topology: {msg}"),
            Self::NotFound => f.write_str("simulation object not found"),
            Self::CapacityExceeded => f.write_str("simulation capacity exceeded"),
            Self::InvalidArgument => f.write_str("invalid simulation argument"),
            Self::InvalidState => f.write_str("invalid simulation state"),
            Self::Link(err) => write!(f, "link error: {err}"),
            Self::Ip(err) => write!(f, "IP error: {err}"),
            Self::Tcp(err) => write!(f, "TCP error: {err}"),
            Self::App(err) => write!(f, "application error: {err}"),
            Self::BadNode(id) => write!(f, "unknown node {id}"),
            Self::BadScenario(msg) => write!(f, "bad scenario: {msg}"),
        }
    }
}

impl std::error::Error for SimError {}

impl From<LinkError> for SimError {
    fn from(value: LinkError) -> Self {
        Self::Link(value)
    }
}

impl From<IpError> for SimError {
    fn from(value: IpError) -> Self {
        Self::Ip(value)
    }
}

impl From<TcpError> for SimError {
    fn from(value: TcpError) -> Self {
        Self::Tcp(value)
    }
}

impl From<AppError> for SimError {
    fn from(value: AppError) -> Self {
        Self::App(value)
    }
}

/// Result alias.
pub type SimResult<T> = std::result::Result<T, SimError>;
