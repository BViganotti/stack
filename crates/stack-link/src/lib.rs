//! Stack link layer: Ethernet II framing, MAC addresses and FCS.

pub mod error;
pub mod ethernet;

pub use error::{LinkError, Result};
pub use ethernet::{crc32, EtherType, EthernetFrame, MacAddr, ETHERNET_HEADER_LEN, MAX_PAYLOAD};
