//! Stack applications: UDP, DNS, DHCP, file transfer and a sockets facade.

pub mod error;
pub mod udp;

pub use error::{AppError, AppResult};
pub use udp::{UdpConfig, UdpDatagram, UdpEndpoint};
