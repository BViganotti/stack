//! DNS message codec, authoritative zone server and iterative UDP resolver.
//!
//! Names are ASCII labels (letters, digits, hyphen, underscore), labels are at
//! most 63 bytes, names at most 253 bytes, and compression pointers must point
//! strictly backwards with a bounded hop count. This is a deliberately small
//! but real DNS subset: A, AAAA, CNAME, NS, PTR, MX, TXT, SOA and unknown RRs.

use crate::error::{AppError, AppResult};
use stack_ip::ipv4::Ipv4Addr;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// A canonical DNS name. Root is the empty string.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DnsName(String);

impl DnsName {
    /// The root name.
    pub const ROOT: &'static str = "";

    /// Parses a presentation name, removing one trailing dot and lowercasing.
    pub fn parse(name: &str) -> AppResult<Self> {
        let trimmed = name.strip_suffix('.').unwrap_or(name);
        if trimmed.len() > 253 {
            return Err(AppError::BadName);
        }
        if trimmed.is_empty() {
            return Ok(Self(String::new()));
        }
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(AppError::BadName);
            }
            if !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(AppError::BadName);
            }
        }
        Ok(Self(trimmed.to_ascii_lowercase()))
    }

    /// Presentation form without a trailing dot.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True for the root.
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    fn wire_len(&self) -> AppResult<usize> {
        if self.is_root() {
            return Ok(1);
        }
        let mut len = 1; // terminal zero
        for label in self.0.split('.') {
            if label.is_empty() || label.len() > 63 {
                return Err(AppError::BadName);
            }
            len += 1 + label.len();
        }
        if len > 255 {
            return Err(AppError::BadName);
        }
        Ok(len)
    }
}

impl fmt::Display for DnsName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            f.write_str(".")
        } else {
            f.write_str(&self.0)
        }
    }
}

impl FromStr for DnsName {
    type Err = AppError;

    fn from_str(s: &str) -> AppResult<Self> {
        Self::parse(s)
    }
}

/// DNS record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DnsType {
    /// IPv4 address.
    A,
    /// Name server.
    Ns,
    /// Canonical name.
    Cname,
    /// Start of authority.
    Soa,
    /// Pointer.
    Ptr,
    /// Mail exchange.
    Mx,
    /// Text.
    Txt,
    /// IPv6 address.
    Aaaa,
    /// Service locator.
    Srv,
    /// EDNS options.
    Opt,
    /// Uninterpreted type.
    Other(u16),
}

impl DnsType {
    /// Wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Opt => 41,
            Self::Other(v) => v,
        }
    }

    /// Parses a wire type.
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            41 => Self::Opt,
            other => Self::Other(other),
        }
    }

    /// Presentation mnemonic.
    pub const fn mnemonic(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Ns => "NS",
            Self::Cname => "CNAME",
            Self::Soa => "SOA",
            Self::Ptr => "PTR",
            Self::Mx => "MX",
            Self::Txt => "TXT",
            Self::Aaaa => "AAAA",
            Self::Srv => "SRV",
            Self::Opt => "OPT",
            Self::Other(_) => "TYPE",
        }
    }
}

impl fmt::Display for DnsType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(v) => write!(f, "TYPE{v}"),
            other => f.write_str(other.mnemonic()),
        }
    }
}

/// DNS class. IN is the only class the workbench serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DnsClass {
    /// Internet.
    In,
    /// Uninterpreted class.
    Other(u16),
}

impl DnsClass {
    /// Wire value.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::In => 1,
            Self::Other(v) => v,
        }
    }

    /// Parses a wire class.
    pub const fn from_u16(v: u16) -> Self {
        if v == 1 {
            Self::In
        } else {
            Self::Other(v)
        }
    }
}

/// DNS header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DnsFlags {
    /// Response.
    pub response: bool,
    /// Opcode (4 bits).
    pub opcode: u8,
    /// Authoritative answer.
    pub authoritative: bool,
    /// Truncated.
    pub truncated: bool,
    /// Recursion desired.
    pub recursion_desired: bool,
    /// Recursion available.
    pub recursion_available: bool,
    /// Authenticated data (DNSSEC bit, passed through).
    pub authenticated_data: bool,
    /// Response code (4 bits).
    pub rcode: u8,
}

impl DnsFlags {
    /// Default query flags: recursion desired.
    pub fn query() -> Self {
        Self {
            recursion_desired: true,
            ..Self::default()
        }
    }

    /// Default authoritative response flags.
    pub fn response(rcode: u8) -> Self {
        Self {
            response: true,
            authoritative: true,
            rcode: rcode & 0x0f,
            ..Self::default()
        }
    }

    /// Parses the 16-bit flags field.
    pub fn from_u16(bits: u16) -> Self {
        Self {
            response: bits & 0x8000 != 0,
            opcode: ((bits >> 11) & 0x0f) as u8,
            authoritative: bits & 0x0400 != 0,
            truncated: bits & 0x0200 != 0,
            recursion_desired: bits & 0x0100 != 0,
            recursion_available: bits & 0x0080 != 0,
            authenticated_data: bits & 0x0020 != 0,
            rcode: (bits & 0x000f) as u8,
        }
    }

    /// Encodes the flags field.
    pub fn bits(self) -> u16 {
        (if self.response { 0x8000 } else { 0 })
            | (u16::from(self.opcode & 0x0f) << 11)
            | (if self.authoritative { 0x0400 } else { 0 })
            | (if self.truncated { 0x0200 } else { 0 })
            | (if self.recursion_desired { 0x0100 } else { 0 })
            | (if self.recursion_available { 0x0080 } else { 0 })
            | (if self.authenticated_data { 0x0020 } else { 0 })
            | u16::from(self.rcode & 0x0f)
    }
}

/// A DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    /// Query name.
    pub name: DnsName,
    /// Query type.
    pub qtype: DnsType,
    /// Query class.
    pub qclass: DnsClass,
}

/// Record data. Unknown types are preserved raw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsRData {
    /// IPv4 address.
    A(Ipv4Addr),
    /// IPv6 address.
    Aaaa([u8; 16]),
    /// A domain name (NS, CNAME, PTR).
    Name(DnsName),
    /// Mail exchanger.
    Mx {
        /// Preference, lower first.
        preference: u16,
        /// Exchange host.
        exchange: DnsName,
    },
    /// One or more character strings.
    Txt(Vec<Vec<u8>>),
    /// Start of authority.
    Soa {
        /// Primary name server.
        mname: DnsName,
        /// Responsible mailbox.
        rname: DnsName,
        /// Serial.
        serial: u32,
        /// Refresh.
        refresh: u32,
        /// Retry.
        retry: u32,
        /// Expire.
        expire: u32,
        /// Minimum TTL.
        minimum: u32,
    },
    /// Opaque or unimplemented data.
    Other(Vec<u8>),
}

/// A DNS resource record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Owner name.
    pub name: DnsName,
    /// Record type.
    pub rtype: DnsType,
    /// Record class.
    pub class: DnsClass,
    /// Time to live in seconds.
    pub ttl: u32,
    /// Record data.
    pub rdata: DnsRData,
}

impl DnsRecord {
    /// Builds an A record.
    pub fn a(name: DnsName, addr: Ipv4Addr, ttl: u32) -> Self {
        Self {
            name,
            rtype: DnsType::A,
            class: DnsClass::In,
            ttl,
            rdata: DnsRData::A(addr),
        }
    }

    /// Builds a CNAME record.
    pub fn cname(name: DnsName, target: DnsName, ttl: u32) -> Self {
        Self {
            name,
            rtype: DnsType::Cname,
            class: DnsClass::In,
            ttl,
            rdata: DnsRData::Name(target),
        }
    }

    /// Human-readable data for the UI.
    pub fn data_string(&self) -> String {
        match &self.rdata {
            DnsRData::A(addr) => addr.to_string(),
            DnsRData::Aaaa(bytes) => {
                let groups: Vec<String> = bytes
                    .chunks_exact(2)
                    .map(|c| format!("{:x}", u16::from_be_bytes([c[0], c[1]])))
                    .collect();
                groups.join(":")
            }
            DnsRData::Name(name) => name.to_string(),
            DnsRData::Mx {
                preference,
                exchange,
            } => format!("{preference} {exchange}"),
            DnsRData::Txt(parts) => parts
                .iter()
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect::<Vec<_>>()
                .join(" "),
            DnsRData::Soa { mname, serial, .. } => format!("{mname} serial {serial}"),
            DnsRData::Other(data) => format!("{} bytes", data.len()),
        }
    }
}

/// A complete DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    /// Transaction id.
    pub id: u16,
    /// Header flags.
    pub flags: DnsFlags,
    /// Questions.
    pub questions: Vec<DnsQuestion>,
    /// Answer records.
    pub answers: Vec<DnsRecord>,
    /// Authority records.
    pub authorities: Vec<DnsRecord>,
    /// Additional records.
    pub additionals: Vec<DnsRecord>,
}

impl DnsMessage {
    /// Fixed header length.
    pub const HEADER_LEN: usize = 12;
    /// Maximum records per section accepted from the wire.
    pub const MAX_SECTION: usize = 128;
    /// Maximum message bytes.
    pub const MAX_MESSAGE: usize = 65_535;

    /// Builds a recursive query.
    pub fn query(id: u16, name: DnsName, qtype: DnsType) -> Self {
        Self {
            id,
            flags: DnsFlags::query(),
            questions: vec![DnsQuestion {
                name,
                qtype,
                qclass: DnsClass::In,
            }],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    /// A short summary for traces.
    pub fn summary(&self) -> String {
        let q = self
            .questions
            .first()
            .map(|q| format!("{} {}", q.name, q.qtype))
            .unwrap_or_else(|| "(no question)".to_string());
        format!(
            "{} id={} answers={} rcode={}",
            if self.flags.response {
                "response"
            } else {
                "query"
            },
            self.id,
            self.answers.len(),
            self.flags.rcode
        ) + " "
            + &q
    }

    /// Parses a DNS message from the wire.
    pub fn parse(data: &[u8]) -> AppResult<Self> {
        if data.len() < Self::HEADER_LEN {
            return Err(AppError::Truncated);
        }
        if data.len() > Self::MAX_MESSAGE {
            return Err(AppError::TooLarge);
        }
        let id = u16::from_be_bytes([data[0], data[1]]);
        let flags = DnsFlags::from_u16(u16::from_be_bytes([data[2], data[3]]));
        let qd = usize::from(u16::from_be_bytes([data[4], data[5]]));
        let an = usize::from(u16::from_be_bytes([data[6], data[7]]));
        let ns = usize::from(u16::from_be_bytes([data[8], data[9]]));
        let ar = usize::from(u16::from_be_bytes([data[10], data[11]]));
        if [qd, an, ns, ar].iter().any(|&n| n > Self::MAX_SECTION) {
            return Err(AppError::BadDns);
        }
        let mut pos = Self::HEADER_LEN;
        let mut questions = Vec::with_capacity(qd);
        for _ in 0..qd {
            let (name, next) = parse_name(data, pos)?;
            pos = next;
            if pos + 4 > data.len() {
                return Err(AppError::Truncated);
            }
            let qtype = DnsType::from_u16(u16::from_be_bytes([data[pos], data[pos + 1]]));
            let qclass = DnsClass::from_u16(u16::from_be_bytes([data[pos + 2], data[pos + 3]]));
            pos += 4;
            questions.push(DnsQuestion {
                name,
                qtype,
                qclass,
            });
        }
        let mut answers = Vec::with_capacity(an);
        for _ in 0..an {
            let (record, next) = parse_record(data, pos)?;
            pos = next;
            answers.push(record);
        }
        let mut authorities = Vec::with_capacity(ns);
        for _ in 0..ns {
            let (record, next) = parse_record(data, pos)?;
            pos = next;
            authorities.push(record);
        }
        let mut additionals = Vec::with_capacity(ar);
        for _ in 0..ar {
            let (record, next) = parse_record(data, pos)?;
            pos = next;
            additionals.push(record);
        }
        Ok(Self {
            id,
            flags,
            questions,
            answers,
            authorities,
            additionals,
        })
    }

    /// Encodes without name compression.
    pub fn encode(&self) -> AppResult<Vec<u8>> {
        for section in [&self.answers, &self.authorities, &self.additionals] {
            if section.len() > u16::MAX as usize {
                return Err(AppError::TooLarge);
            }
        }
        if self.questions.len() > u16::MAX as usize {
            return Err(AppError::TooLarge);
        }
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.bits().to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());
        for q in &self.questions {
            write_name(&mut out, &q.name)?;
            out.extend_from_slice(&q.qtype.as_u16().to_be_bytes());
            out.extend_from_slice(&q.qclass.as_u16().to_be_bytes());
        }
        for record in self
            .answers
            .iter()
            .chain(self.authorities.iter())
            .chain(self.additionals.iter())
        {
            write_record(&mut out, record)?;
        }
        if out.len() > Self::MAX_MESSAGE {
            return Err(AppError::TooLarge);
        }
        Ok(out)
    }
}

fn write_name(out: &mut Vec<u8>, name: &DnsName) -> AppResult<()> {
    name.wire_len()?;
    if name.is_root() {
        out.push(0);
        return Ok(());
    }
    let mut total = 0usize;
    for label in name.as_str().split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(AppError::BadName);
        }
        let bytes = label.as_bytes();
        total += 1 + bytes.len();
        if total > 253 {
            return Err(AppError::BadName);
        }
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.push(0);
    Ok(())
}

fn parse_name(data: &[u8], start: usize) -> AppResult<(DnsName, usize)> {
    if start >= data.len() {
        return Err(AppError::Truncated);
    }
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut consumed_end: Option<usize> = None;
    let mut hops = 0usize;
    let mut total = 0usize;
    loop {
        if pos >= data.len() {
            return Err(AppError::Truncated);
        }
        let byte = data[pos];
        if byte & 0xc0 == 0xc0 {
            if pos + 1 >= data.len() {
                return Err(AppError::Truncated);
            }
            let pointer = (usize::from(byte & 0x3f) << 8) | usize::from(data[pos + 1]);
            if consumed_end.is_none() {
                consumed_end = Some(pos + 2);
            }
            // Strictly backward pointers make loops impossible. The hop cap is
            // a second line of defence.
            if pointer >= pos || hops >= 32 {
                return Err(AppError::BadPointer);
            }
            hops += 1;
            pos = pointer;
            continue;
        }
        if byte & 0xc0 != 0 {
            return Err(AppError::BadName);
        }
        let len = usize::from(byte);
        if len == 0 {
            if consumed_end.is_none() {
                consumed_end = Some(pos + 1);
            }
            break;
        }
        if len > 63 || pos + 1 + len > data.len() {
            return Err(AppError::BadName);
        }
        let label_bytes = &data[pos + 1..pos + 1 + len];
        if !label_bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return Err(AppError::BadName);
        }
        let label = std::str::from_utf8(label_bytes)
            .map_err(|_| AppError::BadName)?
            .to_ascii_lowercase();
        labels.push(label);
        pos += 1 + len;
        total = total.checked_add(1 + len).ok_or(AppError::BadName)?;
        if total > 253 {
            return Err(AppError::BadName);
        }
    }
    let name = DnsName(labels.join("."));
    Ok((name, consumed_end.ok_or(AppError::BadName)?))
}

fn parse_record(data: &[u8], pos: usize) -> AppResult<(DnsRecord, usize)> {
    let (name, mut pos) = parse_name(data, pos)?;
    if pos + 10 > data.len() {
        return Err(AppError::Truncated);
    }
    let rtype = DnsType::from_u16(u16::from_be_bytes([data[pos], data[pos + 1]]));
    let class = DnsClass::from_u16(u16::from_be_bytes([data[pos + 2], data[pos + 3]]));
    let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
    let rdlen = usize::from(u16::from_be_bytes([data[pos + 8], data[pos + 9]]));
    pos += 10;
    let end = pos.checked_add(rdlen).ok_or(AppError::BadRecord)?;
    if end > data.len() {
        return Err(AppError::Truncated);
    }
    let rdata = match rtype {
        DnsType::A => {
            if rdlen != 4 {
                return Err(AppError::BadRecord);
            }
            DnsRData::A(Ipv4Addr([
                data[pos],
                data[pos + 1],
                data[pos + 2],
                data[pos + 3],
            ]))
        }
        DnsType::Aaaa => {
            if rdlen != 16 {
                return Err(AppError::BadRecord);
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&data[pos..end]);
            DnsRData::Aaaa(bytes)
        }
        DnsType::Ns | DnsType::Cname | DnsType::Ptr => {
            let (target, next) = parse_name(data, pos)?;
            if next > end {
                return Err(AppError::BadRecord);
            }
            DnsRData::Name(target)
        }
        DnsType::Mx => {
            if rdlen < 3 {
                return Err(AppError::BadRecord);
            }
            let preference = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let (exchange, next) = parse_name(data, pos + 2)?;
            if next > end {
                return Err(AppError::BadRecord);
            }
            DnsRData::Mx {
                preference,
                exchange,
            }
        }
        DnsType::Txt => {
            let mut parts = Vec::new();
            let mut cursor = pos;
            while cursor < end {
                let len = usize::from(data[cursor]);
                cursor += 1;
                if cursor + len > end {
                    return Err(AppError::BadRecord);
                }
                parts.push(data[cursor..cursor + len].to_vec());
                cursor += len;
            }
            DnsRData::Txt(parts)
        }
        DnsType::Soa => {
            let (mname, next) = parse_name(data, pos)?;
            let (rname, mut cursor) = parse_name(data, next)?;
            if cursor + 20 > end {
                return Err(AppError::BadRecord);
            }
            let serial = u32::from_be_bytes([
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3],
            ]);
            cursor += 4;
            let refresh = u32::from_be_bytes([
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3],
            ]);
            cursor += 4;
            let retry = u32::from_be_bytes([
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3],
            ]);
            cursor += 4;
            let expire = u32::from_be_bytes([
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3],
            ]);
            cursor += 4;
            let minimum = u32::from_be_bytes([
                data[cursor],
                data[cursor + 1],
                data[cursor + 2],
                data[cursor + 3],
            ]);
            DnsRData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            }
        }
        _ => DnsRData::Other(data[pos..end].to_vec()),
    };
    Ok((
        DnsRecord {
            name,
            rtype,
            class,
            ttl,
            rdata,
        },
        end,
    ))
}

fn write_record(out: &mut Vec<u8>, record: &DnsRecord) -> AppResult<()> {
    write_name(out, &record.name)?;
    out.extend_from_slice(&record.rtype.as_u16().to_be_bytes());
    out.extend_from_slice(&record.class.as_u16().to_be_bytes());
    out.extend_from_slice(&record.ttl.to_be_bytes());
    let len_pos = out.len();
    out.extend_from_slice(&[0, 0]);
    let start = out.len();
    match (&record.rtype, &record.rdata) {
        (DnsType::A, DnsRData::A(addr)) => out.extend_from_slice(&addr.0),
        (DnsType::Aaaa, DnsRData::Aaaa(bytes)) => out.extend_from_slice(bytes),
        (DnsType::Ns, DnsRData::Name(name))
        | (DnsType::Cname, DnsRData::Name(name))
        | (DnsType::Ptr, DnsRData::Name(name)) => write_name(out, name)?,
        (
            DnsType::Mx,
            DnsRData::Mx {
                preference,
                exchange,
            },
        ) => {
            out.extend_from_slice(&preference.to_be_bytes());
            write_name(out, exchange)?;
        }
        (DnsType::Txt, DnsRData::Txt(parts)) => {
            for part in parts {
                if part.len() > 255 {
                    return Err(AppError::BadRecord);
                }
                out.push(part.len() as u8);
                out.extend_from_slice(part);
            }
        }
        (
            DnsType::Soa,
            DnsRData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            },
        ) => {
            write_name(out, mname)?;
            write_name(out, rname)?;
            for value in [serial, refresh, retry, expire, minimum] {
                out.extend_from_slice(&value.to_be_bytes());
            }
        }
        (_, DnsRData::Other(data)) => out.extend_from_slice(data),
        _ => return Err(AppError::BadRecord),
    }
    let rdlen = out.len() - start;
    if rdlen > u16::MAX as usize {
        return Err(AppError::TooLarge);
    }
    out[len_pos..len_pos + 2].copy_from_slice(&(rdlen as u16).to_be_bytes());
    Ok(())
}

/// An authoritative DNS zone with a bounded record set.
#[derive(Debug, Clone)]
pub struct DnsZone {
    origin: DnsName,
    records: Vec<DnsRecord>,
    capacity: usize,
}

impl DnsZone {
    /// Creates a zone with a record cap.
    pub fn new(origin: DnsName, capacity: usize) -> Self {
        Self {
            origin,
            records: Vec::new(),
            capacity: capacity.max(1),
        }
    }

    /// Zone origin.
    pub fn origin(&self) -> &DnsName {
        &self.origin
    }

    /// Adds a record, returning duplicate/limit errors.
    pub fn add(&mut self, record: DnsRecord) -> AppResult<()> {
        if self.records.len() >= self.capacity {
            return Err(AppError::CapacityExceeded);
        }
        self.records.push(record);
        Ok(())
    }

    /// Convenience: add an A record from a presentation address.
    pub fn add_a(&mut self, name: &str, addr: &str, ttl: u32) -> AppResult<()> {
        let name = DnsName::parse(name)?;
        let addr: Ipv4Addr = addr.parse().map_err(|_| AppError::BadRecord)?;
        self.add(DnsRecord::a(name, addr, ttl))
    }

    /// Convenience: add a CNAME.
    pub fn add_cname(&mut self, name: &str, target: &str, ttl: u32) -> AppResult<()> {
        let name = DnsName::parse(name)?;
        let target = DnsName::parse(target)?;
        self.add(DnsRecord::cname(name, target, ttl))
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Records in insertion order.
    pub fn records(&self) -> &[DnsRecord] {
        &self.records
    }

    /// Resolves a query against this zone. `rcode` 3 means NXDOMAIN.
    pub fn answer(&self, query: &DnsMessage, max_answers: usize) -> DnsMessage {
        let mut response = DnsMessage {
            id: query.id,
            flags: DnsFlags {
                response: true,
                authoritative: true,
                recursion_desired: query.flags.recursion_desired,
                ..DnsFlags::default()
            },
            questions: query.questions.clone(),
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        };
        if query.questions.len() != 1 || query.flags.opcode != 0 {
            response.flags.rcode = 1; // FORMERR
            return response;
        }
        let question = &query.questions[0];
        if question.qclass != DnsClass::In {
            response.flags.rcode = 4; // NOTIMP
            return response;
        }
        let name_exists = self.records.iter().any(|r| r.name == question.name);
        if !name_exists {
            response.flags.rcode = 3; // NXDOMAIN
            return response;
        }
        let mut answers = Vec::new();
        let mut current = question.name.clone();
        for _ in 0..8 {
            let matching: Vec<&DnsRecord> = self
                .records
                .iter()
                .filter(|r| r.name == current && r.rtype == question.qtype)
                .collect();
            if !matching.is_empty() {
                for record in matching
                    .into_iter()
                    .take(max_answers - answers.len().min(max_answers))
                {
                    answers.push(record.clone());
                }
                break;
            }
            if question.qtype != DnsType::Cname {
                if let Some(cname) = self
                    .records
                    .iter()
                    .find(|r| r.name == current && r.rtype == DnsType::Cname)
                {
                    answers.push(cname.clone());
                    if let DnsRData::Name(target) = &cname.rdata {
                        current = target.clone();
                        continue;
                    }
                }
            }
            break;
        }
        response.answers = answers;
        response
    }
}

/// An authoritative DNS server.
#[derive(Debug, Clone)]
pub struct DnsServer {
    zone: DnsZone,
    max_answers: usize,
}

impl DnsServer {
    /// Creates a server for a zone.
    pub fn new(zone: DnsZone) -> Self {
        Self {
            zone,
            max_answers: 32,
        }
    }

    /// Zone access.
    pub fn zone(&self) -> &DnsZone {
        &self.zone
    }

    /// Handles a wire query and returns a wire response.
    pub fn handle(&self, wire: &[u8], _now_us: u64) -> AppResult<Vec<u8>> {
        let query = DnsMessage::parse(wire)?;
        if query.flags.response {
            return Err(AppError::BadDns);
        }
        let response = self.zone.answer(&query, self.max_answers);
        response.encode()
    }
}

/// A resolver event (UDP send or timeout).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolverEvent {
    /// Send this query wire to the server.
    Send {
        /// Transaction id.
        id: u16,
        /// Encoded DNS query.
        wire: Vec<u8>,
    },
    /// Query exhausted retries.
    Timeout {
        /// Transaction id.
        id: u16,
    },
}

/// A resolved answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// Query id.
    pub id: u16,
    /// Resolved records.
    pub records: Vec<DnsRecord>,
    /// Response code.
    pub rcode: u8,
    /// Whether the result came from the cache.
    pub cached: bool,
}

impl DnsAnswer {
    /// First A record address, if any.
    pub fn first_a(&self) -> Option<Ipv4Addr> {
        self.records.iter().find_map(|r| match r.rdata {
            DnsRData::A(addr) => Some(addr),
            _ => None,
        })
    }
}

#[derive(Debug)]
struct Pending {
    name: DnsName,
    qtype: DnsType,
    wire: Vec<u8>,
    deadline_us: u64,
    attempts: u32,
}

#[derive(Debug)]
struct CacheEntry {
    records: Vec<DnsRecord>,
    rcode: u8,
    expires_us: u64,
}

/// A bounded UDP DNS resolver with cache and retransmission.
#[derive(Debug)]
pub struct DnsResolver {
    next_id: u16,
    pending: BTreeMap<u16, Pending>,
    cache: BTreeMap<(DnsName, DnsType), CacheEntry>,
    max_pending: usize,
    max_cache: usize,
    timeout_us: u64,
    max_attempts: u32,
}

impl DnsResolver {
    /// Creates a resolver with a deterministic starting id.
    pub fn new(seed: u16) -> Self {
        Self {
            next_id: seed,
            pending: BTreeMap::new(),
            cache: BTreeMap::new(),
            max_pending: 64,
            max_cache: 512,
            timeout_us: 1_000_000,
            max_attempts: 4,
        }
    }

    /// Resolver with custom timing.
    pub fn with_timing(seed: u16, timeout_us: u64, max_attempts: u32) -> Self {
        let mut resolver = Self::new(seed);
        resolver.timeout_us = timeout_us.max(1_000);
        resolver.max_attempts = max_attempts.clamp(1, 16);
        resolver
    }

    /// Starts a query. A cached non-expired answer is returned immediately.
    pub fn query(&mut self, name: &str, qtype: DnsType, now_us: u64) -> AppResult<QueryStart> {
        let name = DnsName::parse(name)?;
        if let Some(entry) = self.cache.get(&(name.clone(), qtype)) {
            if entry.expires_us > now_us {
                return Ok(QueryStart::Cached(DnsAnswer {
                    id: 0,
                    records: entry.records.clone(),
                    rcode: entry.rcode,
                    cached: true,
                }));
            }
        }
        if self.pending.len() >= self.max_pending {
            return Err(AppError::CapacityExceeded);
        }
        let id = self.alloc_id();
        let message = DnsMessage::query(id, name.clone(), qtype);
        let wire = message.encode()?;
        self.pending.insert(
            id,
            Pending {
                name,
                qtype,
                wire: wire.clone(),
                deadline_us: now_us.saturating_add(self.timeout_us),
                attempts: 1,
            },
        );
        Ok(QueryStart::Sent { id, wire })
    }

    fn alloc_id(&mut self) -> u16 {
        loop {
            self.next_id = self.next_id.wrapping_add(1);
            if !self.pending.contains_key(&self.next_id) {
                return self.next_id;
            }
        }
    }

    /// Processes a response. Unknown ids are ignored with `BadDns`.
    pub fn on_response(&mut self, wire: &[u8], now_us: u64) -> AppResult<DnsAnswer> {
        let message = DnsMessage::parse(wire)?;
        let Some(pending) = self.pending.remove(&message.id) else {
            return Err(AppError::BadDns);
        };
        let ttl = message
            .answers
            .iter()
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0)
            .min(86_400);
        if self.cache.len() >= self.max_cache
            && !self
                .cache
                .contains_key(&(pending.name.clone(), pending.qtype))
        {
            if let Some(key) = self.cache.keys().next().cloned() {
                self.cache.remove(&key);
            }
        }
        self.cache.insert(
            (pending.name.clone(), pending.qtype),
            CacheEntry {
                records: message.answers.clone(),
                rcode: message.flags.rcode,
                expires_us: now_us.saturating_add(u64::from(ttl) * 1_000_000),
            },
        );
        Ok(DnsAnswer {
            id: message.id,
            records: message.answers,
            rcode: message.flags.rcode,
            cached: false,
        })
    }

    /// Retransmits expired queries and reports exhausted ones.
    pub fn poll(&mut self, now_us: u64) -> Vec<ResolverEvent> {
        let mut events = Vec::new();
        let mut remove = Vec::new();
        for (&id, pending) in &mut self.pending {
            if now_us >= pending.deadline_us {
                if pending.attempts >= self.max_attempts {
                    remove.push(id);
                    events.push(ResolverEvent::Timeout { id });
                } else {
                    pending.attempts += 1;
                    pending.deadline_us = now_us.saturating_add(self.timeout_us);
                    events.push(ResolverEvent::Send {
                        id,
                        wire: pending.wire.clone(),
                    });
                }
            }
        }
        for id in remove {
            self.pending.remove(&id);
        }
        events
    }

    /// Number of pending queries.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Number of cached entries.
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// Non-expiring diagnostic lookup.
    pub fn cached_answer(&self, name: &str, qtype: DnsType) -> Option<DnsAnswer> {
        let name = DnsName::parse(name).ok()?;
        self.cache.get(&(name, qtype)).map(|entry| DnsAnswer {
            id: 0,
            records: entry.records.clone(),
            rcode: entry.rcode,
            cached: true,
        })
    }
}

/// Result of starting a DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryStart {
    /// Query was sent with this id and wire bytes.
    Sent {
        /// Transaction id.
        id: u16,
        /// Encoded query.
        wire: Vec<u8>,
    },
    /// An unexpired cached answer satisfied the query.
    Cached(DnsAnswer),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> DnsName {
        DnsName::parse(s).unwrap()
    }

    fn zone() -> DnsZone {
        let mut z = DnsZone::new(name("stack.local"), 16);
        z.add_a("files.stack.local", "10.0.0.10", 60).unwrap();
        z.add_a("files.stack.local", "10.0.0.11", 60).unwrap();
        z.add_cname("www.stack.local", "files.stack.local", 60)
            .unwrap();
        z
    }

    #[test]
    fn query_round_trip() {
        let q = DnsMessage::query(0x1234, name("files.stack.local"), DnsType::A);
        let wire = q.encode().unwrap();
        assert!(wire.len() > 12);
        let parsed = DnsMessage::parse(&wire).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.questions[0].name.as_str(), "files.stack.local");
        assert_eq!(parsed.questions[0].qtype, DnsType::A);
        assert!(parsed.flags.recursion_desired);
        assert!(!parsed.flags.response);
    }

    #[test]
    fn zone_answers_a_cname_and_nxdomain() {
        let server = DnsServer::new(zone());
        let q = DnsMessage::query(1, name("files.stack.local"), DnsType::A);
        let response = DnsMessage::parse(&server.handle(&q.encode().unwrap(), 0).unwrap()).unwrap();
        assert_eq!(response.flags.rcode, 0);
        assert_eq!(response.answers.len(), 2);
        assert_eq!(response.answers[0].data_string(), "10.0.0.10");
        let q = DnsMessage::query(2, name("www.stack.local"), DnsType::A);
        let response = DnsMessage::parse(&server.handle(&q.encode().unwrap(), 0).unwrap()).unwrap();
        // CNAME followed by the target A records.
        assert_eq!(response.answers.len(), 3);
        assert_eq!(response.answers[0].rtype, DnsType::Cname);

        let q = DnsMessage::query(3, name("missing.stack.local"), DnsType::A);
        let response = DnsMessage::parse(&server.handle(&q.encode().unwrap(), 0).unwrap()).unwrap();
        assert_eq!(response.flags.rcode, 3);
        assert!(response.answers.is_empty());
    }

    #[test]
    fn txt_and_unknown_records_round_trip() {
        let mut msg = DnsMessage::query(9, name("stack.local"), DnsType::Txt);
        msg.flags.response = true;
        msg.answers.push(DnsRecord {
            name: name("stack.local"),
            rtype: DnsType::Txt,
            class: DnsClass::In,
            ttl: 1,
            rdata: DnsRData::Txt(vec![b"hello".to_vec(), b"world".to_vec()]),
        });
        msg.answers.push(DnsRecord {
            name: name("stack.local"),
            rtype: DnsType::Other(99),
            class: DnsClass::In,
            ttl: 2,
            rdata: DnsRData::Other(vec![1, 2, 3]),
        });
        let wire = msg.encode().unwrap();
        let parsed = DnsMessage::parse(&wire).unwrap();
        assert_eq!(parsed.answers, msg.answers);
    }

    #[test]
    fn compression_pointer_is_followed() {
        // Header + question "a." + A/IN + answer pointer to name at offset 12.
        let mut wire = Vec::new();
        wire.extend_from_slice(&7u16.to_be_bytes());
        wire.extend_from_slice(&DnsFlags::response(0).bits().to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&0u16.to_be_bytes());
        wire.extend_from_slice(&[1, b'a', 0]);
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&[0xc0, 12]);
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&60u32.to_be_bytes());
        wire.extend_from_slice(&4u16.to_be_bytes());
        wire.extend_from_slice(&[10, 0, 0, 7]);
        let parsed = DnsMessage::parse(&wire).unwrap();
        assert_eq!(parsed.answers[0].name.as_str(), "a");
    }

    #[test]
    fn compression_loops_and_forward_pointers_rejected() {
        let mut wire = vec![0; 12];
        wire[4..6].copy_from_slice(&1u16.to_be_bytes());
        // At offset 12 a pointer to itself.
        wire.extend_from_slice(&[0xc0, 12]);
        assert_eq!(DnsMessage::parse(&wire), Err(AppError::BadPointer));
        // Forward pointer to 14 (itself+2).
        let mut wire2 = vec![0; 12];
        wire2[4..6].copy_from_slice(&1u16.to_be_bytes());
        wire2.extend_from_slice(&[0xc0, 14]);
        assert_eq!(DnsMessage::parse(&wire2), Err(AppError::BadPointer));
    }

    #[test]
    fn malformed_labels_and_counts_rejected() {
        let mut wire = DnsMessage::query(1, name("a"), DnsType::A)
            .encode()
            .unwrap();
        wire[4..6].copy_from_slice(&200u16.to_be_bytes());
        assert_eq!(DnsMessage::parse(&wire), Err(AppError::BadDns));
        let mut wire = vec![0; 12];
        wire[4..6].copy_from_slice(&1u16.to_be_bytes());
        wire.extend_from_slice(&[64]);
        assert!(DnsMessage::parse(&wire).is_err());
        assert!(DnsName::parse("a..b").is_err());
        assert!(DnsName::parse(&"a".repeat(64)).is_err());
        assert!(DnsName::parse("bad name").is_err());
    }

    #[test]
    fn resolver_sends_receives_and_caches() {
        let server = DnsServer::new(zone());
        let mut resolver = DnsResolver::new(0);
        let (id, wire) = match resolver.query("files.stack.local", DnsType::A, 0).unwrap() {
            QueryStart::Sent { id, wire } => (id, wire),
            QueryStart::Cached(_) => panic!("unexpected cache hit"),
        };
        let response = server.handle(&wire, 0).unwrap();
        let answer = resolver.on_response(&response, 1_000).unwrap();
        assert_eq!(answer.id, id);
        assert_eq!(answer.first_a(), Some(Ipv4Addr::new(10, 0, 0, 10)));
        assert_eq!(resolver.pending(), 0);
        assert_eq!(resolver.cache_len(), 1);
        match resolver
            .query("files.stack.local", DnsType::A, 2_000)
            .unwrap()
        {
            QueryStart::Cached(a) => assert!(a.cached && a.records.len() == 2),
            _ => panic!("expected cache"),
        }
        // Expired cache causes a new query.
        assert!(matches!(
            resolver
                .query("files.stack.local", DnsType::A, 62_000_000)
                .unwrap(),
            QueryStart::Sent { .. }
        ));
    }

    #[test]
    fn resolver_retransmits_and_times_out() {
        let mut r = DnsResolver::with_timing(1, 1_000, 2);
        let (id, _) = match r.query("a.stack", DnsType::A, 0).unwrap() {
            QueryStart::Sent { id, wire } => (id, wire),
            _ => panic!(),
        };
        let events = r.poll(1_000);
        assert!(matches!(
            events[0],
            ResolverEvent::Send { id: got, .. } if got == id
        ));
        let events = r.poll(2_000);
        assert_eq!(events, vec![ResolverEvent::Timeout { id }]);
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn unknown_response_id_rejected() {
        let mut r = DnsResolver::new(5);
        let wire = DnsMessage::query(999, name("a"), DnsType::A)
            .encode()
            .unwrap();
        assert_eq!(r.on_response(&wire, 0), Err(AppError::BadDns));
    }
}
