//! Strict, bounded HTTP/1.x request parsing and response construction for the
//! loopback Studio server.

use std::collections::BTreeMap;
use std::io::Read;

/// Maximum request line bytes.
pub const MAX_REQUEST_LINE: usize = 8 * 1024;
/// Maximum header block bytes (including request line).
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Maximum header count.
pub const MAX_HEADERS: usize = 64;
/// Maximum body bytes.
pub const MAX_BODY: usize = 64 * 1024;

/// HTTP parsing errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// Connection closed or read failed before a complete header.
    Truncated,
    /// Header block above the limit.
    HeaderTooLarge,
    /// Too many headers.
    TooManyHeaders,
    /// Request line malformed.
    BadRequestLine,
    /// Method unsupported.
    BadMethod,
    /// Header syntax invalid.
    BadHeader,
    /// Content-Length invalid or duplicated.
    BadContentLength,
    /// Body above the limit.
    BodyTooLarge,
    /// Transfer-Encoding or other unsupported framing.
    Unsupported,
    /// Percent-encoding invalid.
    BadPercent,
    /// I/O failure.
    Io,
}

impl std::fmt::Display for HttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated HTTP request",
            Self::HeaderTooLarge => "HTTP header too large",
            Self::TooManyHeaders => "too many HTTP headers",
            Self::BadRequestLine => "malformed HTTP request line",
            Self::BadMethod => "unsupported HTTP method",
            Self::BadHeader => "malformed HTTP header",
            Self::BadContentLength => "invalid Content-Length",
            Self::BodyTooLarge => "HTTP body too large",
            Self::Unsupported => "unsupported HTTP framing",
            Self::BadPercent => "invalid percent encoding",
            Self::Io => "HTTP read failure",
        })
    }
}

impl std::error::Error for HttpError {}

/// A parsed HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Uppercase method.
    pub method: String,
    /// Decoded path.
    pub path: String,
    /// Decoded query parameters.
    pub query: BTreeMap<String, String>,
    /// Lowercase header names.
    pub headers: BTreeMap<String, String>,
    /// Body bytes.
    pub body: Vec<u8>,
    /// HTTP minor version (0 or 1).
    pub minor_version: u8,
}

impl Request {
    /// Header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    /// Query lookup.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    /// True for a JSON content type.
    pub fn is_json(&self) -> bool {
        self.header("content-type").is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        })
    }

    /// Parses a body as JSON.
    pub fn json(&self) -> Result<crate::json::Value, crate::json::JsonError> {
        let text =
            std::str::from_utf8(&self.body).map_err(|_| crate::json::JsonError::BadString)?;
        crate::json::parse(text)
    }
}

/// Parses one request from a reader. Only `Content-Length` bodies are accepted;
/// chunked transfer encoding is rejected.
pub fn parse<R: Read>(reader: &mut R) -> Result<Request, HttpError> {
    let mut buffer = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        if let Some(pos) = find_header_end(&buffer) {
            header_end = pos;
            break;
        }
        if buffer.len() > MAX_HEADER_BYTES {
            return Err(HttpError::HeaderTooLarge);
        }
        match reader.read(&mut chunk) {
            Ok(0) => return Err(HttpError::Truncated),
            Ok(n) => {
                buffer.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return Err(HttpError::Io),
        }
    }
    if header_end > MAX_HEADER_BYTES {
        return Err(HttpError::HeaderTooLarge);
    }
    let header_block = &buffer[..header_end];
    let mut lines = split_crlf(header_block);
    let request_line = lines.next().ok_or(HttpError::BadRequestLine)?;
    if request_line.len() > MAX_REQUEST_LINE {
        return Err(HttpError::HeaderTooLarge);
    }
    let request_line = std::str::from_utf8(request_line).map_err(|_| HttpError::BadRequestLine)?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(HttpError::BadRequestLine)?;
    let target = parts.next().ok_or(HttpError::BadRequestLine)?;
    let version = parts.next().ok_or(HttpError::BadRequestLine)?;
    if parts.next().is_some() {
        return Err(HttpError::BadRequestLine);
    }
    let method = method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "HEAD" | "OPTIONS") {
        return Err(HttpError::BadMethod);
    }
    if !target.starts_with('/') {
        return Err(HttpError::BadRequestLine);
    }
    let minor_version = match version {
        "HTTP/1.0" => 0,
        "HTTP/1.1" => 1,
        _ => return Err(HttpError::BadRequestLine),
    };
    let (raw_path, raw_query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let path = percent_decode(raw_path, false)?;
    let mut query = BTreeMap::new();
    if let Some(raw_query) = raw_query {
        for pair in raw_query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(key, true)?;
            let value = percent_decode(value, true)?;
            if !key.is_empty() {
                query.insert(key, value);
            }
        }
    }
    let mut headers = BTreeMap::new();
    let mut count = 0usize;
    for line in lines {
        count += 1;
        if count > MAX_HEADERS {
            return Err(HttpError::TooManyHeaders);
        }
        if line.is_empty() {
            continue;
        }
        let line = std::str::from_utf8(line).map_err(|_| HttpError::BadHeader)?;
        let (name, value) = line.split_once(':').ok_or(HttpError::BadHeader)?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(HttpError::BadHeader);
        }
        let value = value.trim();
        if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(HttpError::BadHeader);
        }
        if name == "transfer-encoding" {
            return Err(HttpError::Unsupported);
        }
        if headers.insert(name.clone(), value.to_string()).is_some() && name == "content-length" {
            return Err(HttpError::BadContentLength);
        }
    }
    let content_length = match headers.get("content-length") {
        Some(value) => {
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::BadContentLength);
            }
            let parsed: usize = value.parse().map_err(|_| HttpError::BadContentLength)?;
            if parsed > MAX_BODY {
                return Err(HttpError::BodyTooLarge);
            }
            parsed
        }
        None => 0,
    };
    let body_start = header_end + 4;
    let mut body = buffer.get(body_start..).unwrap_or(&[]).to_vec();
    while body.len() < content_length {
        match reader.read(&mut chunk) {
            Ok(0) => return Err(HttpError::Truncated),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return Err(HttpError::Io),
        }
        if body.len() > MAX_BODY {
            return Err(HttpError::BodyTooLarge);
        }
    }
    body.truncate(content_length);
    Ok(Request {
        method,
        path,
        query,
        headers,
        body,
        minor_version,
    })
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|w| w == b"\r\n\r\n")
}

fn split_crlf(block: &[u8]) -> impl Iterator<Item = &[u8]> {
    block.split(|&b| b == b'\n').map(|line| {
        if let Some(stripped) = line.strip_suffix(b"\r") {
            stripped
        } else {
            line
        }
    })
}

fn percent_decode(input: &str, plus_space: bool) -> Result<String, HttpError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(HttpError::BadPercent);
                }
                let hi = hex(bytes[i + 1]).ok_or(HttpError::BadPercent)?;
                let lo = hex(bytes[i + 2]).ok_or(HttpError::BadPercent)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| HttpError::BadPercent)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// A response with security headers appropriate for a local tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// Status code.
    pub status: u16,
    /// Content type.
    pub content_type: String,
    /// Extra headers.
    pub headers: Vec<(String, String)>,
    /// Body bytes.
    pub body: Vec<u8>,
}

impl Response {
    /// Builds a response.
    pub fn new(status: u16, content_type: &str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: content_type.to_string(),
            headers: Vec::new(),
            body,
        }
    }

    /// A JSON response.
    pub fn json(value: &crate::json::Value) -> Self {
        Self::new(
            200,
            "application/json; charset=utf-8",
            value.to_string().into_bytes(),
        )
    }

    /// A plain text response.
    pub fn text(status: u16, text: &str) -> Self {
        Self::new(
            status,
            "text/plain; charset=utf-8",
            text.as_bytes().to_vec(),
        )
    }

    /// An HTML response.
    pub fn html(body: &str) -> Self {
        Self::new(200, "text/html; charset=utf-8", body.as_bytes().to_vec())
    }

    /// A no-content response.
    pub fn empty(status: u16) -> Self {
        Self::new(status, "text/plain; charset=utf-8", Vec::new())
    }

    /// Adds a header.
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// Encodes status line, headers and body.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.body.len());
        let reason = reason_phrase(self.status);
        out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", self.status, reason).as_bytes());
        out.extend_from_slice(format!("Content-Type: {}\r\n", self.content_type).as_bytes());
        out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        out.extend_from_slice(b"Cache-Control: no-store\r\n");
        out.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
        out.extend_from_slice(b"X-Frame-Options: DENY\r\n");
        out.extend_from_slice(b"Referrer-Policy: no-referrer\r\n");
        out.extend_from_slice(
            b"Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'\r\n",
        );
        out.extend_from_slice(b"Connection: close\r\n");
        for (name, value) in &self.headers {
            out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn request(raw: &str) -> Result<Request, HttpError> {
        parse(&mut Cursor::new(raw.as_bytes()))
    }

    #[test]
    fn parses_get_with_query() {
        let req = request(
            "GET /api/state?token=abc&loss=12 HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: x\r\n\r\n",
        )
        .unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/state");
        assert_eq!(req.param("token"), Some("abc"));
        assert_eq!(req.param("loss"), Some("12"));
        assert_eq!(req.header("host"), Some("127.0.0.1"));
        assert!(req.body.is_empty());
    }

    #[test]
    fn parses_post_json_body() {
        let body = r#"{"action":"step","ms":50}"#;
        let raw = format!(
            "POST /api/control?x=%20 HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let req = request(&raw).unwrap();
        assert!(req.is_json());
        assert_eq!(req.param("x"), Some(" "));
        assert_eq!(
            req.json().unwrap().get("action").and_then(|v| v.as_str()),
            Some("step")
        );
    }

    #[test]
    fn percent_decoding_is_strict() {
        assert_eq!(percent_decode("/a%20b", false).unwrap(), "/a b");
        assert_eq!(percent_decode("a+b", true).unwrap(), "a b");
        assert_eq!(percent_decode("a+b", false).unwrap(), "a+b");
        assert_eq!(percent_decode("%zz", false), Err(HttpError::BadPercent));
        assert_eq!(percent_decode("%2", false), Err(HttpError::BadPercent));
        assert_eq!(percent_decode("%ff", false), Err(HttpError::BadPercent));
    }

    #[test]
    fn rejects_bad_request_lines_and_methods() {
        assert_eq!(request(""), Err(HttpError::Truncated));
        assert_eq!(request("GET /\r\n\r\n"), Err(HttpError::BadRequestLine));
        assert_eq!(
            request("BREW / HTTP/1.1\r\n\r\n"),
            Err(HttpError::BadMethod)
        );
        assert_eq!(
            request("GET http://x/ HTTP/1.1\r\n\r\n"),
            Err(HttpError::BadRequestLine)
        );
        assert_eq!(
            request("GET / HTTP/2.0\r\n\r\n"),
            Err(HttpError::BadRequestLine)
        );
    }

    #[test]
    fn rejects_header_attacks_and_oversize() {
        let duplicate = "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx";
        assert_eq!(request(duplicate), Err(HttpError::BadContentLength));
        let bad_length = "POST / HTTP/1.1\r\nContent-Length: nope\r\n\r\n";
        assert_eq!(request(bad_length), Err(HttpError::BadContentLength));
        let chunked = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(request(chunked), Err(HttpError::Unsupported));
        let big_body = format!(
            "POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert_eq!(request(&big_body), Err(HttpError::BodyTooLarge));
        let many = format!(
            "GET / HTTP/1.1\r\n{}\r\n",
            "X: y\r\n".repeat(MAX_HEADERS + 1)
        );
        assert_eq!(request(&many), Err(HttpError::TooManyHeaders));
        let long = format!(
            "GET / HTTP/1.1\r\nX: {}\r\n\r\n",
            "a".repeat(MAX_HEADER_BYTES)
        );
        assert_eq!(request(&long), Err(HttpError::HeaderTooLarge));
        let bad_header = "GET / HTTP/1.1\r\nBad Header: x\r\n\r\n";
        assert_eq!(request(bad_header), Err(HttpError::BadHeader));
    }

    #[test]
    fn truncation_and_io() {
        let raw = "GET / HTTP/1.1\r\nContent-Length: 10\r\n\r\nshort";
        assert_eq!(request(raw), Err(HttpError::Truncated));
        struct Fail;
        impl Read for Fail {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("fail"))
            }
        }
        assert_eq!(parse(&mut Fail), Err(HttpError::Io));
    }

    #[test]
    fn response_has_security_headers_and_length() {
        let response = Response::json(&crate::json::Value::object([("ok", true.into())]));
        let encoded = String::from_utf8(response.encode()).unwrap();
        assert!(encoded.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(encoded.contains("Content-Type: application/json"));
        assert!(encoded.contains("Content-Security-Policy:"));
        assert!(encoded.contains("Content-Length: 11"));
        assert!(encoded.ends_with(r#"{"ok":true}"#));
    }
}
