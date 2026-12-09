//! Stack applications: UDP, DNS, DHCP, file transfer and a sockets facade.

pub mod dhcp;
pub mod dns;
pub mod error;
pub mod transfer;
pub mod udp;

pub use dhcp::{
    ClientMac, DhcpClient, DhcpClientEvent, DhcpClientState, DhcpConfig, DhcpMessage,
    DhcpMessageType, DhcpOption, DhcpServer, Lease, LeaseConfig,
};
pub use dns::{
    DnsAnswer, DnsClass, DnsFlags, DnsMessage, DnsName, DnsRData, DnsRecord, DnsResolver,
    DnsServer, DnsType, DnsZone, QueryStart, ResolverEvent,
};
pub use error::{AppError, AppResult};
pub use transfer::{FileCatalog, TransferClient, TransferServer, TransferState};
pub use udp::{UdpConfig, UdpDatagram, UdpEndpoint};
