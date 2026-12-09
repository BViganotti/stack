//! ICMPv4 messages used by the stack: echo, destination unreachable and time
//! exceeded. Unknown types are preserved losslessly for inspection.

use crate::checksum::{internet_checksum, verify_checksum};
use crate::error::{IpError, Result};
use std::fmt;

/// ICMP type codes understood by the workbench.
pub mod types {
    /// Echo reply.
    pub const ECHO_REPLY: u8 = 0;
    /// Destination unreachable.
    pub const DEST_UNREACHABLE: u8 = 3;
    /// Source quench (obsolete, parsed opaquely).
    pub const SOURCE_QUENCH: u8 = 4;
    /// Redirect.
    pub const REDIRECT: u8 = 5;
    /// Echo request.
    pub const ECHO_REQUEST: u8 = 8;
    /// Router advertisement.
    pub const ROUTER_ADVERTISEMENT: u8 = 9;
    /// Router solicitation.
    pub const ROUTER_SOLICITATION: u8 = 10;
    /// Time exceeded.
    pub const TIME_EXCEEDED: u8 = 11;
    /// Parameter problem.
    pub const PARAMETER_PROBLEM: u8 = 12;
    /// Timestamp request.
    pub const TIMESTAMP_REQUEST: u8 = 13;
    /// Timestamp reply.
    pub const TIMESTAMP_REPLY: u8 = 14;
}

/// Destination-unreachable code names.
pub fn unreachable_code_name(code: u8) -> &'static str {
    match code {
        0 => "network unreachable",
        1 => "host unreachable",
        2 => "protocol unreachable",
        3 => "port unreachable",
        4 => "fragmentation needed",
        5 => "source route failed",
        6 => "destination network unknown",
        7 => "destination host unknown",
        9 => "network administratively prohibited",
        10 => "host administratively prohibited",
        13 => "communication administratively filtered",
        _ => "unreachable",
    }
}

/// A decoded ICMP message. `rest` is the four-byte type-specific field:
/// identifier/sequence for echo, zero for errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpPacket {
    /// Message type.
    pub msg_type: u8,
    /// Type-specific code.
    pub code: u8,
    /// Checksum as decoded (zero on freshly built messages).
    pub checksum: u16,
    /// Four type-specific bytes.
    pub rest: [u8; 4],
    /// Remaining body: echo data for echo, the quoted datagram for errors.
    pub body: Vec<u8>,
}

impl IcmpPacket {
    /// Fixed ICMP header length.
    pub const HEADER_LEN: usize = 8;
    /// Hard body limit (IPv4 max payload minus header).
    pub const MAX_BODY: usize = 65_507;

    /// Builds an echo request.
    pub fn echo_request(identifier: u16, sequence: u16, data: &[u8]) -> Result<Self> {
        Self::echo(types::ECHO_REQUEST, identifier, sequence, data)
    }

    /// Builds an echo reply.
    pub fn echo_reply(identifier: u16, sequence: u16, data: &[u8]) -> Result<Self> {
        Self::echo(types::ECHO_REPLY, identifier, sequence, data)
    }

    fn echo(msg_type: u8, identifier: u16, sequence: u16, data: &[u8]) -> Result<Self> {
        if data.len() > Self::MAX_BODY {
            return Err(IpError::TooLarge);
        }
        let rest = [
            (identifier >> 8) as u8,
            identifier as u8,
            (sequence >> 8) as u8,
            sequence as u8,
        ];
        Ok(Self {
            msg_type,
            code: 0,
            checksum: 0,
            rest,
            body: data.to_vec(),
        })
    }

    /// Builds destination unreachable, quoting at most the first 64 bytes of
    /// the original datagram (header plus leading payload).
    pub fn destination_unreachable(code: u8, original: &[u8]) -> Result<Self> {
        if code > 15 {
            return Err(IpError::BadIcmp);
        }
        Self::error(types::DEST_UNREACHABLE, code, original)
    }

    /// Builds time exceeded, quoting at most 64 bytes.
    pub fn time_exceeded(code: u8, original: &[u8]) -> Result<Self> {
        if code > 1 {
            return Err(IpError::BadIcmp);
        }
        Self::error(types::TIME_EXCEEDED, code, original)
    }

    fn error(msg_type: u8, code: u8, original: &[u8]) -> Result<Self> {
        let quoted = original.len().min(64);
        Ok(Self {
            msg_type,
            code,
            checksum: 0,
            rest: [0; 4],
            body: original[..quoted].to_vec(),
        })
    }

    /// Builds parameter problem with the offending byte pointer.
    pub fn parameter_problem(pointer: u8, original: &[u8]) -> Result<Self> {
        let mut msg = Self::error(types::PARAMETER_PROBLEM, 0, original)?;
        msg.rest = [pointer, 0, 0, 0];
        Ok(msg)
    }

    /// Parses an ICMP message. When `verify` is true the checksum must match.
    pub fn parse(data: &[u8], verify: bool) -> Result<Self> {
        if data.len() < Self::HEADER_LEN {
            return Err(IpError::Truncated);
        }
        if data.len() - Self::HEADER_LEN > Self::MAX_BODY {
            return Err(IpError::TooLarge);
        }
        if verify && !verify_checksum(data) {
            return Err(IpError::BadChecksum);
        }
        let msg_type = data[0];
        let code = data[1];
        if msg_type == types::DEST_UNREACHABLE && code > 15 {
            return Err(IpError::BadIcmp);
        }
        if msg_type == types::TIME_EXCEEDED && code > 1 {
            return Err(IpError::BadIcmp);
        }
        let checksum = u16::from_be_bytes([data[2], data[3]]);
        let rest = [data[4], data[5], data[6], data[7]];
        Ok(Self {
            msg_type,
            code,
            checksum,
            rest,
            body: data[Self::HEADER_LEN..].to_vec(),
        })
    }

    /// Encodes with a freshly computed checksum; updates `checksum` to the
    /// value written.
    pub fn encode(&mut self) -> Result<Vec<u8>> {
        if self.body.len() > Self::MAX_BODY {
            return Err(IpError::TooLarge);
        }
        let mut out = Vec::with_capacity(8 + self.body.len());
        out.push(self.msg_type);
        out.push(self.code);
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.rest);
        out.extend_from_slice(&self.body);
        let checksum = internet_checksum(&out);
        self.checksum = checksum;
        out[2..4].copy_from_slice(&checksum.to_be_bytes());
        Ok(out)
    }

    /// Echo identifier, when this is an echo message.
    pub fn echo_id(&self) -> Option<u16> {
        if self.msg_type == types::ECHO_REQUEST || self.msg_type == types::ECHO_REPLY {
            Some(u16::from_be_bytes([self.rest[0], self.rest[1]]))
        } else {
            None
        }
    }

    /// Echo sequence, when this is an echo message.
    pub fn echo_seq(&self) -> Option<u16> {
        if self.msg_type == types::ECHO_REQUEST || self.msg_type == types::ECHO_REPLY {
            Some(u16::from_be_bytes([self.rest[2], self.rest[3]]))
        } else {
            None
        }
    }

    /// True for the error message types.
    pub fn is_error(&self) -> bool {
        matches!(
            self.msg_type,
            types::DEST_UNREACHABLE
                | types::SOURCE_QUENCH
                | types::REDIRECT
                | types::TIME_EXCEEDED
                | types::PARAMETER_PROBLEM
        )
    }

    /// Short trace/inspector summary.
    pub fn summary(&self) -> String {
        match self.msg_type {
            types::ECHO_REQUEST => format!(
                "echo request id={} seq={} bytes={}",
                self.echo_id().unwrap_or(0),
                self.echo_seq().unwrap_or(0),
                self.body.len()
            ),
            types::ECHO_REPLY => format!(
                "echo reply id={} seq={} bytes={}",
                self.echo_id().unwrap_or(0),
                self.echo_seq().unwrap_or(0),
                self.body.len()
            ),
            types::DEST_UNREACHABLE => {
                format!("unreachable: {}", unreachable_code_name(self.code))
            }
            types::TIME_EXCEEDED => format!(
                "time exceeded: {}",
                if self.code == 0 { "ttl" } else { "reassembly" }
            ),
            types::PARAMETER_PROBLEM => format!("parameter problem at byte {}", self.rest[0]),
            _ => format!("ICMP type {} code {}", self.msg_type, self.code),
        }
    }
}

impl fmt::Display for IcmpPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_round_trip_and_checksum() {
        let mut request = IcmpPacket::echo_request(0x1234, 7, b"stack").unwrap();
        assert_eq!(request.echo_id(), Some(0x1234));
        assert_eq!(request.echo_seq(), Some(7));
        let raw = request.encode().unwrap();
        assert_eq!(raw.len(), 13);
        assert!(verify_checksum(&raw));
        let parsed = IcmpPacket::parse(&raw, true).unwrap();
        assert_eq!(parsed.body, b"stack");
        assert_eq!(parsed.checksum, request.checksum);
        assert!(!parsed.is_error());

        let mut reply = IcmpPacket::echo_reply(0x1234, 7, b"stack").unwrap();
        let raw2 = reply.encode().unwrap();
        assert_ne!(request.checksum, reply.checksum);
        assert_eq!(
            IcmpPacket::parse(&raw2, true).unwrap().msg_type,
            types::ECHO_REPLY
        );
    }

    #[test]
    fn checksum_rejects_corruption() {
        let raw = IcmpPacket::echo_request(1, 2, b"hello")
            .unwrap()
            .encode()
            .unwrap();
        let mut corrupt = raw;
        corrupt[8] ^= 0x40;
        assert_eq!(IcmpPacket::parse(&corrupt, true), Err(IpError::BadChecksum));
        assert!(IcmpPacket::parse(&corrupt, false).is_ok());
    }

    #[test]
    fn malformed_headers_rejected() {
        assert_eq!(IcmpPacket::parse(&[], true), Err(IpError::Truncated));
        assert_eq!(IcmpPacket::parse(&[8; 7], true), Err(IpError::Truncated));
        let mut raw = IcmpPacket::echo_request(0, 0, &[])
            .unwrap()
            .encode()
            .unwrap();
        raw[0] = types::DEST_UNREACHABLE;
        raw[1] = 99;
        raw[2..4].copy_from_slice(&[0, 0]);
        let sum = internet_checksum(&raw);
        raw[2..4].copy_from_slice(&sum.to_be_bytes());
        assert_eq!(IcmpPacket::parse(&raw, true), Err(IpError::BadIcmp));
    }

    #[test]
    fn errors_quote_bounded_original() {
        let mut original = vec![0x45u8; 100];
        let msg = IcmpPacket::destination_unreachable(3, &original).unwrap();
        assert_eq!(msg.body.len(), 64);
        assert!(msg.is_error());
        assert_eq!(msg.summary(), "unreachable: port unreachable");
        original.truncate(10);
        let msg = IcmpPacket::time_exceeded(0, &original).unwrap();
        assert_eq!(msg.body.len(), 10);
        assert_eq!(msg.summary(), "time exceeded: ttl");
        assert!(IcmpPacket::destination_unreachable(16, &[]).is_err());
        assert!(IcmpPacket::time_exceeded(2, &[]).is_err());
    }

    #[test]
    fn unknown_types_survive() {
        let mut msg = IcmpPacket {
            msg_type: 200,
            code: 9,
            checksum: 0,
            rest: [1, 2, 3, 4],
            body: vec![9, 9, 9],
        };
        let raw = msg.encode().unwrap();
        let parsed = IcmpPacket::parse(&raw, true).unwrap();
        assert_eq!(parsed.msg_type, 200);
        assert_eq!(parsed.rest, [1, 2, 3, 4]);
        assert_eq!(parsed.body, vec![9, 9, 9]);
        assert!(parsed.summary().contains("type 200"));
    }

    #[test]
    fn oversize_body_rejected() {
        assert!(IcmpPacket::echo_request(0, 0, &vec![0; IcmpPacket::MAX_BODY + 1]).is_err());
    }
}
