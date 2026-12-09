//! Errors for UDP, DNS, DHCP, sockets and the transfer protocol.

use std::fmt;

/// Application-layer errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppError {
    /// Datagram or message too short.
    Truncated,
    /// Datagram or message above its hard limit.
    TooLarge,
    /// UDP length field inconsistent with the input.
    BadLength,
    /// Checksum mismatch.
    BadChecksum,
    /// A port was zero or otherwise invalid.
    BadPort,
    /// No socket is bound to the destination.
    PortUnreachable,
    /// A socket table or receive queue hit its bound.
    CapacityExceeded,
    /// Socket identifier is unknown or of the wrong kind.
    BadSocket,
    /// DNS name, label or pointer was malformed.
    BadName,
    /// DNS record data was malformed for its type.
    BadRecord,
    /// DNS message counts or sections were inconsistent.
    BadDns,
    /// Compression pointer loop or forward pointer.
    BadPointer,
    /// No answer with the requested type.
    NoAnswer,
    /// Resolver query timed out.
    ResolverTimeout,
    /// DHCP packet or option was malformed.
    BadDhcp,
    /// DHCP server has no free leases.
    NoLease,
    /// DHCP request was refused.
    DhcpNak,
    /// Transfer frame magic/type/length was invalid.
    BadTransfer,
    /// Transfer checksum did not match.
    TransferChecksum,
    /// A file was not found in the catalog.
    FileNotFound,
    /// Operation is invalid for the current state.
    InvalidState,
    /// Numeric conversion failed.
    Overflow,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated application message",
            Self::TooLarge => "application message exceeds limit",
            Self::BadLength => "invalid length field",
            Self::BadChecksum => "checksum mismatch",
            Self::BadPort => "invalid port",
            Self::PortUnreachable => "destination port unreachable",
            Self::CapacityExceeded => "application buffer or table is full",
            Self::BadSocket => "invalid or mismatched socket",
            Self::BadName => "malformed DNS name",
            Self::BadRecord => "malformed DNS record",
            Self::BadDns => "malformed DNS message",
            Self::BadPointer => "invalid DNS compression pointer",
            Self::NoAnswer => "no DNS answer of the requested type",
            Self::ResolverTimeout => "DNS resolver timed out",
            Self::BadDhcp => "malformed DHCP message",
            Self::NoLease => "no DHCP lease available",
            Self::DhcpNak => "DHCP request rejected",
            Self::BadTransfer => "malformed file-transfer frame",
            Self::TransferChecksum => "file-transfer checksum mismatch",
            Self::FileNotFound => "file not found",
            Self::InvalidState => "operation invalid for current state",
            Self::Overflow => "numeric overflow",
        })
    }
}

impl std::error::Error for AppError {}

/// Result alias.
pub type AppResult<T> = std::result::Result<T, AppError>;
