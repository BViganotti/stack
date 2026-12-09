//! Error types for the link layer.

use std::fmt;

/// Errors produced by Ethernet, ARP, link and bridge code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkError {
    /// The input was shorter than the fixed header.
    Truncated,
    /// A declared or observed length exceeded a configured limit.
    TooLong,
    /// An Ethernet frame carried an unsupported or jumbo-sized payload.
    PayloadTooLarge,
    /// The frame check sequence did not match.
    BadFcs,
    /// An ARP packet did not describe Ethernet over IPv4 or was malformed.
    UnsupportedArp,
    /// A MAC address string was malformed or a multicast/broadcast address
    /// appeared where a unicast address was required.
    BadMac,
    /// An ARP address string was malformed.
    BadIpv4,
    /// A table or queue reached its configured bound.
    CapacityExceeded,
    /// A stored frame was not addressed to the receiving station.
    WrongDestination,
    /// The operation requires a different link state (for example, disabled).
    InvalidState,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated link-layer input",
            Self::TooLong => "link-layer input exceeds configured limit",
            Self::PayloadTooLarge => "ethernet payload exceeds MTU",
            Self::BadFcs => "ethernet frame check sequence mismatch",
            Self::UnsupportedArp => "unsupported or malformed ARP packet",
            Self::BadMac => "malformed MAC address",
            Self::BadIpv4 => "malformed IPv4 address",
            Self::CapacityExceeded => "link-layer table or queue is full",
            Self::WrongDestination => "frame is not addressed to this station",
            Self::InvalidState => "operation invalid for current link state",
        })
    }
}

impl std::error::Error for LinkError {}

/// Convenient result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, LinkError>;
