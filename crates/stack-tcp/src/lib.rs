//! Stack TCP: codec, sequence arithmetic, RTT and reassembly.

pub mod error;
pub mod reassembly;
pub mod rtt;
pub mod segment;
pub mod seq;

pub use error::{TcpError, TcpResult};
pub use reassembly::{OooBuffer, OooConfig};
pub use rtt::RttEstimator;
pub use segment::{parse_options, Port, TcpFlags, TcpOption, TcpSegment};
