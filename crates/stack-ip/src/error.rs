//! Errors for IPv4, ICMP and routing.

use std::fmt;

/// Protocol errors. Message strings are static to keep error paths allocation
/// free in hot parsing code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpError {
    /// Input shorter than the fixed header.
    Truncated,
    /// Version field was not 4.
    BadVersion,
    /// IHL was outside 5..=15 or the total length was inconsistent.
    BadHeaderLength,
    /// Total length was below the header or above the input.
    BadTotalLength,
    /// The header checksum did not verify.
    BadChecksum,
    /// Reserved flag or reserved fragment bits were set.
    BadFlags,
    /// Fragment offset or length was impossible.
    BadFragment,
    /// A packet exceeded the IPv4 hard limit.
    TooLarge,
    /// Options exceeded 40 bytes or were not word aligned.
    BadOptions,
    /// The packet carried a protocol this layer does not dispatch.
    UnsupportedProtocol,
    /// An ICMP message was malformed for its type.
    BadIcmp,
    /// A reassembly buffer or queue reached its bound.
    CapacityExceeded,
    /// Fragments from different packets were mixed or overlapped.
    OverlapConflict,
    /// The reassembly entry timed out or never completed.
    ReassemblyExpired,
    /// A prefix length above 32 or a route address with host bits set.
    BadPrefix,
    /// No route matches the destination.
    NoRoute,
    /// A routing table operation hit its cap.
    RoutingTableFull,
    /// Numeric conversion failed.
    Overflow,
}

impl fmt::Display for IpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated IP input",
            Self::BadVersion => "not IPv4",
            Self::BadHeaderLength => "invalid IPv4 header length",
            Self::BadTotalLength => "invalid IPv4 total length",
            Self::BadChecksum => "IPv4 checksum mismatch",
            Self::BadFlags => "reserved IPv4 flag set",
            Self::BadFragment => "invalid IPv4 fragment",
            Self::TooLarge => "IPv4 packet exceeds hard limit",
            Self::BadOptions => "invalid IPv4 options",
            Self::UnsupportedProtocol => "unsupported IP protocol",
            Self::BadIcmp => "malformed ICMP message",
            Self::CapacityExceeded => "IP buffer or table is full",
            Self::OverlapConflict => "overlapping or conflicting fragments",
            Self::ReassemblyExpired => "fragment reassembly expired",
            Self::BadPrefix => "invalid IPv4 prefix",
            Self::NoRoute => "no route to destination",
            Self::RoutingTableFull => "routing table is full",
            Self::Overflow => "numeric overflow",
        })
    }
}

impl std::error::Error for IpError {}

/// Result alias for the crate.
pub type Result<T> = std::result::Result<T, IpError>;
