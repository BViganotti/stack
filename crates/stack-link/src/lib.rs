//! Stack link layer: Ethernet II framing, ARP, bridges and link models.

pub mod arp;
pub mod error;
pub mod ethernet;
pub mod link;

pub use error::{LinkError, Result};
pub use ethernet::{crc32, EtherType, EthernetFrame, MacAddr, ETHERNET_HEADER_LEN, MAX_PAYLOAD};
