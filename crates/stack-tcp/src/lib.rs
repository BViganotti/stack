//! Stack TCP: segment codec and errors.

pub mod error;
pub mod segment;

pub use error::{TcpError, TcpResult};
pub use segment::{parse_options, Port, TcpFlags, TcpOption, TcpSegment};
