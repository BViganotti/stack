//! Loopback capability tokens and constant-time comparison.

use std::fmt;
use std::io::Read;

/// Capability token length in bytes before hex encoding.
const TOKEN_BYTES: usize = 16;
/// Hex length.
pub const TOKEN_HEX_LEN: usize = TOKEN_BYTES * 2;

/// A random Studio capability token.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(String);

impl Token {
    /// Generates a token from the OS random device, falling back to a mixed
    /// time/pid value if the device cannot be read. The token is only a
    /// loopback capability, not a cryptographic identity.
    pub fn generate() -> Self {
        let mut bytes = [0u8; TOKEN_BYTES];
        if random_bytes(&mut bytes).is_err() {
            fallback_bytes(&mut bytes);
        }
        let mut out = String::with_capacity(TOKEN_HEX_LEN);
        for byte in bytes {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
        Self(out)
    }

    /// Builds a token from an existing hex string (tests/config).
    pub fn from_hex(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        if value.len() != TOKEN_HEX_LEN || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(Self(value.to_ascii_lowercase()))
    }

    /// Hex token.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Constant-time comparison against a candidate.
    pub fn verify(&self, candidate: &str) -> bool {
        if candidate.len() != self.0.len() {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in self.0.as_bytes().iter().zip(candidate.as_bytes()) {
            diff |= a ^ b;
        }
        diff == 0
    }

    /// Cookie header value.
    pub fn cookie_header(&self) -> String {
        format!("stack_token={}; Path=/; HttpOnly; SameSite=Strict", self.0)
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(redacted)")
    }
}

fn random_bytes(out: &mut [u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut file = std::fs::File::open("/dev/urandom")?;
        file.read_exact(out)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = out;
        Err(std::io::Error::other("no random device"))
    }
}

fn fallback_bytes(out: &mut [u8]) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let pid = u64::from(std::process::id());
    let addr = &out as *const _ as usize as u64;
    let mut x = now ^ pid.rotate_left(17) ^ addr.rotate_left(33);
    for byte in out.iter_mut() {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^= x >> 31;
        *byte = (x >> 24) as u8;
    }
}

/// Extracts `stack_token` from a Cookie header.
pub fn token_from_cookie(cookie: &str) -> Option<&str> {
    for part in cookie.split(';') {
        let (name, value) = part.trim().split_once('=')?;
        if name == "stack_token" {
            return Some(value.trim());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_hex_and_verify() {
        let token = Token::generate();
        assert_eq!(token.as_str().len(), TOKEN_HEX_LEN);
        assert!(token.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(token.verify(token.as_str()));
        let mut wrong = token.as_str().to_string();
        wrong.replace_range(
            ..1,
            if token.as_str().starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        assert!(!token.verify(&wrong));
        assert!(!token.verify(""));
        assert!(!token.verify(&"0".repeat(TOKEN_HEX_LEN + 1)));
    }

    #[test]
    fn hex_validation() {
        assert!(Token::from_hex("00".repeat(TOKEN_BYTES)).is_some());
        assert!(Token::from_hex("zz".repeat(TOKEN_BYTES)).is_none());
        assert!(Token::from_hex("00").is_none());
    }

    #[test]
    fn cookie_parsing() {
        assert_eq!(token_from_cookie("a=1; stack_token=abc; b=2"), Some("abc"));
        assert_eq!(token_from_cookie("a=1"), None);
        assert_eq!(token_from_cookie("stack_token="), Some(""));
        assert_eq!(
            Token::from_hex("ab".repeat(16)).unwrap().cookie_header(),
            format!(
                "stack_token={}; Path=/; HttpOnly; SameSite=Strict",
                "ab".repeat(16)
            )
        );
    }

    #[test]
    fn fallback_bytes_are_not_all_zero() {
        let mut bytes = [0u8; 32];
        fallback_bytes(&mut bytes);
        assert!(bytes.iter().any(|&b| b != 0));
    }
}
