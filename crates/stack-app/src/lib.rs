//! Stack applications: UDP, DNS, DHCP, file transfer and a sockets facade.

pub mod dns;
pub mod error;
pub mod udp;

pub use dns::{
    DnsAnswer, DnsClass, DnsFlags, DnsMessage, DnsName, DnsRData, DnsRecord, DnsResolver,
    DnsServer, DnsType, DnsZone, QueryStart, ResolverEvent,
};
pub use error::{AppError, AppResult};
pub use udp::{UdpConfig, UdpDatagram, UdpEndpoint};
