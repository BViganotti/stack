//! Stack TCP: segment codec, sequence arithmetic, RTT, reassembly and a
//! deterministic Reno connection state machine.

pub mod error;
pub mod rtt;
pub mod segment;
pub mod seq;

pub use error::{TcpError, TcpResult};
pub use rtt::RttEstimator;
pub use segment::{parse_options, Port, TcpFlags, TcpOption, TcpSegment};
