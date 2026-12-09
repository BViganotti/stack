//! TCP errors.

use std::fmt;

/// Errors produced by the TCP codec, state machine and endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpError {
    /// Segment shorter than the fixed header.
    Truncated,
    /// Data offset outside 5..=15 or inconsistent with the input.
    BadHeaderLength,
    /// Pseudo-header checksum mismatch.
    BadChecksum,
    /// Options were malformed, oversized or misaligned.
    BadOptions,
    /// Payload exceeded the TCP/IP hard limit.
    TooLarge,
    /// The operation is not valid in the current connection state.
    InvalidState,
    /// An address/port/argument was invalid.
    InvalidArgument,
    /// A buffer is full.
    BufferFull,
    /// No connection exists for the requested id or tuple.
    ConnectionNotFound,
    /// A table or queue cap was reached.
    CapacityExceeded,
    /// Out-of-order data conflicted with already buffered bytes.
    OverlapConflict,
    /// Too many retransmissions without progress.
    RetransmitLimit,
    /// A timer or sequence condition was violated.
    ProtocolViolation,
    /// The peer refused the connection.
    ConnectionRefused,
    /// The connection is already closed.
    AlreadyClosed,
    /// A segment was outside the receive window.
    OutOfWindow,
}

impl fmt::Display for TcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated TCP segment",
            Self::BadHeaderLength => "invalid TCP data offset",
            Self::BadChecksum => "TCP checksum mismatch",
            Self::BadOptions => "malformed TCP options",
            Self::TooLarge => "TCP segment exceeds hard limit",
            Self::InvalidState => "operation invalid for TCP state",
            Self::InvalidArgument => "invalid TCP argument",
            Self::BufferFull => "TCP buffer is full",
            Self::ConnectionNotFound => "TCP connection not found",
            Self::CapacityExceeded => "TCP table is full",
            Self::OverlapConflict => "conflicting out-of-order TCP data",
            Self::RetransmitLimit => "TCP retransmission limit reached",
            Self::ProtocolViolation => "TCP protocol violation",
            Self::ConnectionRefused => "TCP connection refused",
            Self::AlreadyClosed => "TCP connection already closed",
            Self::OutOfWindow => "TCP segment outside receive window",
        })
    }
}

impl std::error::Error for TcpError {}

/// Result alias.
pub type TcpResult<T> = std::result::Result<T, TcpError>;
