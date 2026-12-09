//! A tiny deterministic file-transfer protocol layered over a reliable byte
//! stream (TCP in the simulator): request frame, bounded response header,
//! length and FNV-1a checksum verification.

use crate::error::{AppError, AppResult};
use std::collections::BTreeMap;

/// Frame magic.
pub const MAGIC: [u8; 4] = *b"STK1";
/// Request type.
pub const TYPE_REQUEST: u8 = 1;
/// Response type.
pub const TYPE_RESPONSE: u8 = 2;
/// Success status.
pub const STATUS_OK: u8 = 0;
/// File-not-found status.
pub const STATUS_NOT_FOUND: u8 = 1;
/// Maximum name length.
pub const MAX_NAME: usize = 255;
/// Maximum file size transferable by this subset.
pub const MAX_FILE: usize = 8 * 1024 * 1024;
/// Maximum response bytes.
pub const MAX_RESPONSE: usize = MAX_FILE + 1024;

/// FNV-1a 32-bit hash used as the transfer integrity check.
pub fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for &byte in data {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// A bounded file catalog.
#[derive(Debug, Clone)]
pub struct FileCatalog {
    files: BTreeMap<String, Vec<u8>>,
    total_bytes: usize,
    max_files: usize,
    max_bytes: usize,
}

impl FileCatalog {
    /// Creates a catalog with limits.
    pub fn new(max_files: usize, max_bytes: usize) -> Self {
        Self {
            files: BTreeMap::new(),
            total_bytes: 0,
            max_files: max_files.max(1),
            max_bytes: max_bytes.clamp(1, 64 * 1024 * 1024),
        }
    }

    /// Adds or replaces a file.
    pub fn add(&mut self, name: &str, data: Vec<u8>) -> AppResult<()> {
        if !valid_name(name) {
            return Err(AppError::BadTransfer);
        }
        if data.len() > MAX_FILE {
            return Err(AppError::TooLarge);
        }
        let old = self.files.get(name).map_or(0, Vec::len);
        let new_total = self
            .total_bytes
            .saturating_sub(old)
            .saturating_add(data.len());
        if new_total > self.max_bytes {
            return Err(AppError::CapacityExceeded);
        }
        if !self.files.contains_key(name) && self.files.len() >= self.max_files {
            return Err(AppError::CapacityExceeded);
        }
        self.total_bytes = new_total;
        self.files.insert(name.to_string(), data);
        Ok(())
    }

    /// Generates a deterministic demo file.
    pub fn add_generated(&mut self, name: &str, size: usize) -> AppResult<()> {
        if size > MAX_FILE {
            return Err(AppError::TooLarge);
        }
        let mut data = Vec::with_capacity(size);
        let mut x = fnv1a32(name.as_bytes()).wrapping_add(0x9e37_79b9);
        for _ in 0..size {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            data.push((x & 0xff) as u8);
        }
        self.add(name, data)
    }

    /// Looks up a file.
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.files.get(name).map(Vec::as_slice)
    }

    /// Names in deterministic order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.files.keys().map(String::as_str)
    }

    /// File count.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Total bytes stored.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }
}

impl Default for FileCatalog {
    fn default() -> Self {
        Self::new(64, 16 * 1024 * 1024)
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' || b == b'/')
        && !name.contains("..")
}

/// Builds a transfer request.
pub fn encode_request(name: &str) -> AppResult<Vec<u8>> {
    if !valid_name(name) {
        return Err(AppError::BadTransfer);
    }
    let mut out = Vec::with_capacity(7 + name.len());
    out.extend_from_slice(&MAGIC);
    out.push(TYPE_REQUEST);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    Ok(out)
}

/// Parses a transfer request and returns the file name.
pub fn decode_request(data: &[u8]) -> AppResult<String> {
    if data.len() < 7 {
        return Err(AppError::Truncated);
    }
    if data[..4] != MAGIC || data[4] != TYPE_REQUEST {
        return Err(AppError::BadTransfer);
    }
    let len = usize::from(u16::from_be_bytes([data[5], data[6]]));
    if len == 0 || len > MAX_NAME || data.len() != 7 + len {
        return Err(AppError::BadTransfer);
    }
    let name = std::str::from_utf8(&data[7..]).map_err(|_| AppError::BadTransfer)?;
    if !valid_name(name) {
        return Err(AppError::BadTransfer);
    }
    Ok(name.to_string())
}

/// An authoritative transfer server.
#[derive(Debug, Clone)]
pub struct TransferServer {
    catalog: FileCatalog,
}

impl TransferServer {
    /// Wraps a catalog.
    pub fn new(catalog: FileCatalog) -> Self {
        Self { catalog }
    }

    /// Catalog access.
    pub fn catalog(&self) -> &FileCatalog {
        &self.catalog
    }

    /// Handles a complete request frame, producing a response frame.
    pub fn handle(&self, request: &[u8]) -> Vec<u8> {
        let (status, name, body) = match decode_request(request) {
            Ok(name) => match self.catalog.get(&name) {
                Some(data) => (STATUS_OK, name, data.to_vec()),
                None => (STATUS_NOT_FOUND, name, Vec::new()),
            },
            Err(_) => (STATUS_NOT_FOUND, String::new(), Vec::new()),
        };
        encode_response(status, &name, &body)
    }
}

/// Encodes a response frame including the file body.
pub fn encode_response(status: u8, name: &str, data: &[u8]) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let name_bytes = &name_bytes[..name_bytes.len().min(MAX_NAME)];
    let mut out = Vec::with_capacity(16 + name_bytes.len() + data.len());
    out.extend_from_slice(&MAGIC);
    out.push(TYPE_RESPONSE);
    out.push(status);
    let length = if status == STATUS_OK { data.len() } else { 0 };
    out.extend_from_slice(&(length as u32).to_be_bytes());
    out.extend_from_slice(&fnv1a32(if status == STATUS_OK { data } else { &[] }).to_be_bytes());
    out.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(name_bytes);
    if status == STATUS_OK {
        out.extend_from_slice(data);
    }
    out
}

/// Parsed response header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferHeader {
    /// Status code.
    pub status: u8,
    /// Expected body length.
    pub length: usize,
    /// Expected FNV-1a checksum of the body.
    pub checksum: u32,
    /// File name.
    pub name: String,
    /// Header length, including the name.
    pub header_len: usize,
}

/// Parses a response header if enough bytes are present.
pub fn parse_response_header(data: &[u8]) -> AppResult<TransferHeader> {
    if data.len() < 16 {
        return Err(AppError::Truncated);
    }
    if data[..4] != MAGIC || data[4] != TYPE_RESPONSE {
        return Err(AppError::BadTransfer);
    }
    let status = data[5];
    if status > STATUS_NOT_FOUND {
        return Err(AppError::BadTransfer);
    }
    let length = u32::from_be_bytes([data[6], data[7], data[8], data[9]]) as usize;
    let checksum = u32::from_be_bytes([data[10], data[11], data[12], data[13]]);
    let name_len = usize::from(u16::from_be_bytes([data[14], data[15]]));
    if name_len > MAX_NAME {
        return Err(AppError::BadTransfer);
    }
    let header_len = 16 + name_len;
    if data.len() < header_len {
        return Err(AppError::Truncated);
    }
    if length > MAX_FILE {
        return Err(AppError::TooLarge);
    }
    let name = std::str::from_utf8(&data[16..header_len])
        .map_err(|_| AppError::BadTransfer)?
        .to_string();
    if status == STATUS_OK && length > 0 && !valid_name(&name) {
        return Err(AppError::BadTransfer);
    }
    Ok(TransferHeader {
        status,
        length,
        checksum,
        name,
        header_len,
    })
}

/// Client transfer state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferState {
    /// No request started.
    Idle,
    /// Request has been built, waiting for a response.
    Receiving,
    /// Complete file verified.
    Done,
    /// Protocol/checksum/not-found failure.
    Failed,
}

/// A bounded client state machine consuming stream bytes.
#[derive(Debug)]
pub struct TransferClient {
    name: String,
    state: TransferState,
    buffer: Vec<u8>,
    header: Option<TransferHeader>,
    file: Vec<u8>,
    error: Option<AppError>,
}

impl TransferClient {
    /// Creates a client.
    pub fn new() -> Self {
        Self {
            name: String::new(),
            state: TransferState::Idle,
            buffer: Vec::new(),
            header: None,
            file: Vec::new(),
            error: None,
        }
    }

    /// Builds a request frame and resets state.
    pub fn request(&mut self, name: &str) -> AppResult<Vec<u8>> {
        let wire = encode_request(name)?;
        self.name = name.to_string();
        self.state = TransferState::Receiving;
        self.buffer.clear();
        self.header = None;
        self.file.clear();
        self.error = None;
        Ok(wire)
    }

    /// Feeds bytes from the stream.
    pub fn on_bytes(&mut self, data: &[u8]) -> AppResult<()> {
        if self.state == TransferState::Done || self.state == TransferState::Failed {
            return Ok(());
        }
        if self.state != TransferState::Receiving {
            return Err(AppError::InvalidState);
        }
        if self.buffer.len().saturating_add(data.len()) > MAX_RESPONSE {
            self.fail(AppError::TooLarge);
            return Err(AppError::TooLarge);
        }
        self.buffer.extend_from_slice(data);
        if self.header.is_none() {
            match parse_response_header(&self.buffer) {
                Ok(header) => {
                    if header.status != STATUS_OK {
                        self.fail(if header.status == STATUS_NOT_FOUND {
                            AppError::FileNotFound
                        } else {
                            AppError::BadTransfer
                        });
                        return Err(self.error.unwrap_or(AppError::BadTransfer));
                    }
                    self.header = Some(header);
                }
                Err(AppError::Truncated) => return Ok(()),
                Err(err) => {
                    self.fail(err);
                    return Err(err);
                }
            }
        }
        let header = self.header.as_ref().ok_or(AppError::InvalidState)?;
        let needed = header.header_len.saturating_add(header.length);
        if self.buffer.len() >= needed {
            let body = &self.buffer[header.header_len..needed];
            if fnv1a32(body) != header.checksum {
                self.fail(AppError::TransferChecksum);
                return Err(AppError::TransferChecksum);
            }
            self.file = body.to_vec();
            if header.name != self.name {
                self.fail(AppError::BadTransfer);
                return Err(AppError::BadTransfer);
            }
            self.state = TransferState::Done;
        }
        Ok(())
    }

    fn fail(&mut self, error: AppError) {
        self.state = TransferState::Failed;
        self.error = Some(error);
    }

    /// State.
    pub fn state(&self) -> TransferState {
        self.state
    }

    /// True when the file is complete and verified.
    pub fn is_done(&self) -> bool {
        self.state == TransferState::Done
    }

    /// Verified file bytes.
    pub fn file(&self) -> Option<&[u8]> {
        if self.state == TransferState::Done {
            Some(&self.file)
        } else {
            None
        }
    }

    /// Takes the verified file.
    pub fn take_file(&mut self) -> Option<Vec<u8>> {
        if self.state == TransferState::Done {
            Some(std::mem::take(&mut self.file))
        } else {
            None
        }
    }

    /// Failure reason.
    pub fn error(&self) -> Option<AppError> {
        self.error
    }

    /// Bytes buffered so far.
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }
}

impl Default for TransferClient {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> FileCatalog {
        let mut c = FileCatalog::default();
        c.add("hello.txt", b"hello stack".to_vec()).unwrap();
        c
    }

    #[test]
    fn request_round_trip_and_bad_names() {
        let wire = encode_request("file.txt").unwrap();
        assert_eq!(decode_request(&wire).unwrap(), "file.txt");
        assert!(encode_request("").is_err());
        assert!(encode_request("../etc/passwd").is_err());
        assert!(encode_request("a b").is_err());
        assert!(encode_request(&"a".repeat(300)).is_err());
        assert_eq!(decode_request(&[]), Err(AppError::Truncated));
        let mut bad = wire;
        bad[0] = b'X';
        assert_eq!(decode_request(&bad), Err(AppError::BadTransfer));
    }

    #[test]
    fn server_response_and_client_verifies() {
        let server = TransferServer::new(catalog());
        let request = encode_request("hello.txt").unwrap();
        let response = server.handle(&request);
        let mut client = TransferClient::new();
        client.request("hello.txt").unwrap();
        // Feed in small chunks to exercise header/body boundaries.
        for chunk in response.chunks(3) {
            client.on_bytes(chunk).unwrap();
        }
        assert!(client.is_done());
        assert_eq!(client.file(), Some(&b"hello stack"[..]));
        assert_eq!(fnv1a32(b"hello stack"), fnv1a32(client.file().unwrap()));
    }

    #[test]
    fn missing_file_and_corruption_fail_cleanly() {
        let server = TransferServer::new(catalog());
        let mut client = TransferClient::new();
        client.request("missing.txt").unwrap();
        let response = server.handle(&encode_request("missing.txt").unwrap());
        assert_eq!(client.on_bytes(&response), Err(AppError::FileNotFound));
        assert_eq!(client.state(), TransferState::Failed);
        assert_eq!(client.error(), Some(AppError::FileNotFound));

        let mut response = server.handle(&encode_request("hello.txt").unwrap());
        let last = response.len() - 1;
        response[last] ^= 0x80;
        let mut client = TransferClient::new();
        client.request("hello.txt").unwrap();
        assert_eq!(client.on_bytes(&response), Err(AppError::TransferChecksum));
        assert_eq!(client.state(), TransferState::Failed);
    }

    #[test]
    fn oversized_and_malformed_headers_rejected() {
        assert_eq!(parse_response_header(&[]), Err(AppError::Truncated));
        let mut response = encode_response(STATUS_OK, "a", b"x");
        response[0] = b'Z';
        assert_eq!(parse_response_header(&response), Err(AppError::BadTransfer));
        let mut response = encode_response(STATUS_OK, "a", b"x");
        response[6..10].copy_from_slice(&(MAX_FILE as u32 + 1).to_be_bytes());
        assert_eq!(parse_response_header(&response), Err(AppError::TooLarge));
        let header = parse_response_header(&encode_response(STATUS_OK, "a", b"x")).unwrap();
        assert_eq!(header.length, 1);
        assert_eq!(header.checksum, fnv1a32(b"x"));
    }

    #[test]
    fn generated_file_is_deterministic_and_bounded() {
        let mut c = FileCatalog::new(4, 2048);
        c.add_generated("big.bin", 1000).unwrap();
        let first = c.get("big.bin").unwrap().to_vec();
        assert_eq!(first.len(), 1000);
        let mut c2 = FileCatalog::new(4, 2048);
        c2.add_generated("big.bin", 1000).unwrap();
        assert_eq!(first, c2.get("big.bin").unwrap());
        assert_eq!(
            c.add("x", vec![0; 2000]).unwrap_err(),
            AppError::CapacityExceeded
        );
    }
}
