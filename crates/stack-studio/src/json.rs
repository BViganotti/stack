//! Minimal JSON value/serializer used by the Studio. No external crates.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// A JSON value. Objects use sorted keys so snapshots are deterministic.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null`.
    Null,
    /// Boolean.
    Bool(bool),
    /// Signed integer.
    Int(i64),
    /// Finite floating point.
    Float(f64),
    /// String.
    String(String),
    /// Array.
    Array(Vec<Value>),
    /// Object with sorted keys.
    Object(BTreeMap<String, Value>),
}

impl Value {
    /// Builds an object from an iterator of pairs.
    pub fn object<I, K>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, Value)>,
        K: Into<String>,
    {
        let mut map = BTreeMap::new();
        for (key, value) in pairs {
            map.insert(key.into(), value);
        }
        Self::Object(map)
    }

    /// Array constructor.
    pub fn array(values: Vec<Value>) -> Self {
        Self::Array(values)
    }

    /// String constructor.
    pub fn string(value: impl Into<String>) -> Self {
        Self::String(value.into())
    }

    /// Serializes compactly.
    pub fn to_string(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    /// Serializes with two-space indentation.
    pub fn to_pretty(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Int(v) => {
                let _ = write!(out, "{v}");
            }
            Self::Float(v) => write_float(out, *v),
            Self::String(v) => write_string(out, v),
            Self::Array(values) => {
                out.push('[');
                for (i, value) in values.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    value.write_to(out);
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (key, value)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(out, key);
                    out.push(':');
                    value.write_to(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Array(values) if !values.is_empty() => {
                out.push_str("[\n");
                for (i, value) in values.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    value.write_pretty(out, indent + 1);
                    if i + 1 < values.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push(']');
            }
            Self::Object(map) if !map.is_empty() => {
                out.push_str("{\n");
                for (i, (key, value)) in map.iter().enumerate() {
                    out.push_str(&"  ".repeat(indent + 1));
                    write_string(out, key);
                    out.push_str(": ");
                    value.write_pretty(out, indent + 1);
                    if i + 1 < map.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str(&"  ".repeat(indent));
                out.push('}');
            }
            other => other.write_to(out),
        }
    }

    /// Object field access.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    /// Mutable object field access.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
        match self {
            Self::Object(map) => map.get_mut(key),
            _ => None,
        }
    }

    /// String conversion.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(v) => Some(v),
            _ => None,
        }
    }

    /// Integer conversion.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Unsigned conversion for non-negative integers.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    /// Boolean conversion.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(v) => Some(*v),
            _ => None,
        }
    }

    /// Array conversion.
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Self::Array(v) => Some(v),
            _ => None,
        }
    }

    /// Object conversion.
    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Self::Object(v) => Some(v),
            _ => None,
        }
    }

    /// Builder-style field insertion.
    pub fn with(mut self, key: &str, value: Value) -> Self {
        if let Self::Object(map) = &mut self {
            map.insert(key.to_string(), value);
        }
        self
    }

    /// Builder-style array push.
    pub fn push(mut self, value: Value) -> Self {
        if let Self::Array(items) = &mut self {
            items.push(value);
        }
        self
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Int(value)
    }
}

impl From<i32> for Value {
    fn from(value: i32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u32> for Value {
    fn from(value: u32) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u8> for Value {
    fn from(value: u8) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<u16> for Value {
    fn from(value: u16) -> Self {
        Self::Int(i64::from(value))
    }
}

impl From<usize> for Value {
    fn from(value: usize) -> Self {
        if value <= i64::MAX as usize {
            Self::Int(value as i64)
        } else {
            Self::Float(value as f64)
        }
    }
}

impl From<u64> for Value {
    fn from(value: u64) -> Self {
        if value <= i64::MAX as u64 {
            Self::Int(value as i64)
        } else {
            Self::Float(value as f64)
        }
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::String(value.to_string())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

fn write_float(out: &mut String, value: f64) {
    if !value.is_finite() {
        out.push_str("null");
    } else if value.fract() == 0.0 && value.abs() < 1e15 {
        let _ = write!(out, "{:.1}", value);
    } else {
        let _ = write!(out, "{value}");
    }
}

fn write_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_scalars_and_escapes() {
        assert_eq!(Value::Null.to_string(), "null");
        assert_eq!(Value::Bool(true).to_string(), "true");
        assert_eq!(Value::Int(-42).to_string(), "-42");
        assert_eq!(Value::Float(1.5).to_string(), "1.5");
        assert_eq!(Value::Float(2.0).to_string(), "2.0");
        assert_eq!(Value::Float(f64::NAN).to_string(), "null");
        assert_eq!(
            Value::string("a\"b\\c\n\t\u{1}").to_string(),
            "\"a\\\"b\\\\c\\n\\t\\u0001\""
        );
    }

    #[test]
    fn objects_are_sorted_and_deterministic() {
        let value = Value::object([
            ("z", Value::Int(1)),
            ("a", Value::array(vec![Value::Bool(false), Value::Null])),
        ]);
        assert_eq!(value.to_string(), "{\"a\":[false,null],\"z\":1}");
        assert_eq!(value.to_string(), value.to_string());
    }

    #[test]
    fn pretty_print_is_stable() {
        let value = Value::object([("a", Value::array(vec![Value::Int(1)]))]);
        let pretty = value.to_pretty();
        assert!(pretty.contains("\n"));
        assert!(pretty.contains("\"a\":"));
    }

    #[test]
    fn accessors_and_builders() {
        let value = Value::Object(BTreeMap::new())
            .with("x", Value::Int(7))
            .with("arr", Value::array(vec![Value::Bool(true)]));
        assert_eq!(value.get("x").and_then(Value::as_i64), Some(7));
        assert_eq!(value.get("x").and_then(Value::as_u64), Some(7));
        assert_eq!(
            value.get("arr").and_then(Value::as_array).map(|a| a.len()),
            Some(1)
        );
        assert_eq!(Value::Int(-1).as_u64(), None);
        assert_eq!(Value::Int(3).as_str(), None);
    }

    #[test]
    fn numeric_conversions_bound_large_values() {
        assert_eq!(Value::from(u64::MAX), Value::Float(u64::MAX as f64));
        assert_eq!(Value::from(42usize), Value::Int(42));
        assert_eq!(Value::from(3u16), Value::Int(3));
    }
}

/// JSON parser errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonError {
    /// Input ended unexpectedly.
    Truncated,
    /// Invalid token/grammar.
    BadSyntax,
    /// More than 32 nested containers.
    TooDeep,
    /// More than 1,024 array items or object fields.
    TooManyItems,
    /// Input above 64 KiB.
    TooLarge,
    /// Invalid UTF-8 or escape.
    BadString,
    /// Number not finite or outside range.
    BadNumber,
}

impl std::fmt::Display for JsonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated JSON",
            Self::BadSyntax => "invalid JSON syntax",
            Self::TooDeep => "JSON nesting too deep",
            Self::TooManyItems => "JSON container too large",
            Self::TooLarge => "JSON input too large",
            Self::BadString => "invalid JSON string",
            Self::BadNumber => "invalid JSON number",
        })
    }
}

impl std::error::Error for JsonError {}

const MAX_JSON_INPUT: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 32;
const MAX_JSON_ITEMS: usize = 1024;

/// Parses a bounded JSON document.
pub fn parse(input: &str) -> Result<Value, JsonError> {
    if input.len() > MAX_JSON_INPUT {
        return Err(JsonError::TooLarge);
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let value = parser.value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError::BadSyntax);
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn value(&mut self) -> Result<Value, JsonError> {
        self.skip_ws();
        let byte = *self.bytes.get(self.pos).ok_or(JsonError::Truncated)?;
        match byte {
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(Value::Null)
            }
            b't' => {
                self.expect_literal(b"true")?;
                Ok(Value::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(Value::Bool(false))
            }
            b'"' => Ok(Value::String(self.string()?)),
            b'[' => self.array(),
            b'{' => self.object(),
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(JsonError::BadSyntax),
        }
    }

    fn expect_literal(&mut self, literal: &[u8]) -> Result<(), JsonError> {
        if self.bytes[self.pos..].starts_with(literal) {
            self.pos += literal.len();
            Ok(())
        } else {
            Err(JsonError::BadSyntax)
        }
    }

    fn array(&mut self) -> Result<Value, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(JsonError::TooDeep);
        }
        self.pos += 1; // [
        self.skip_ws();
        let mut items = Vec::new();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Array(items));
        }
        loop {
            items.push(self.value()?);
            if items.len() > MAX_JSON_ITEMS {
                return Err(JsonError::TooManyItems);
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => return Err(JsonError::BadSyntax),
                None => return Err(JsonError::Truncated),
            }
        }
        self.depth -= 1;
        Ok(Value::Array(items))
    }

    fn object(&mut self) -> Result<Value, JsonError> {
        self.depth += 1;
        if self.depth > MAX_JSON_DEPTH {
            return Err(JsonError::TooDeep);
        }
        self.pos += 1; // {
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return Err(JsonError::BadSyntax);
            }
            let key = self.string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(JsonError::BadSyntax);
            }
            self.pos += 1;
            let value = self.value()?;
            map.insert(key, value);
            if map.len() > MAX_JSON_ITEMS {
                return Err(JsonError::TooManyItems);
            }
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                Some(_) => return Err(JsonError::BadSyntax),
                None => return Err(JsonError::Truncated),
            }
        }
        self.depth -= 1;
        Ok(Value::Object(map))
    }

    fn string(&mut self) -> Result<String, JsonError> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(JsonError::BadString);
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = *self.bytes.get(self.pos).ok_or(JsonError::Truncated)?;
            self.pos += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let escape = *self.bytes.get(self.pos).ok_or(JsonError::Truncated)?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                if self.bytes.get(self.pos) != Some(&b'\\')
                                    || self.bytes.get(self.pos + 1) != Some(&b'u')
                                {
                                    return Err(JsonError::BadString);
                                }
                                self.pos += 2;
                                let second = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(JsonError::BadString);
                                }
                                0x10000
                                    + ((u32::from(first) - 0xd800) << 10)
                                    + (u32::from(second) - 0xdc00)
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(JsonError::BadString);
                            } else {
                                u32::from(first)
                            };
                            out.push(char::from_u32(code).ok_or(JsonError::BadString)?);
                        }
                        _ => return Err(JsonError::BadString),
                    }
                }
                b if b < 0x20 => return Err(JsonError::BadString),
                b if b < 0x80 => out.push(char::from(b)),
                _ => {
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| JsonError::BadString)?;
                    let ch = rest.chars().next().ok_or(JsonError::BadString)?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
            if out.len() > 65535 {
                return Err(JsonError::TooLarge);
            }
        }
    }

    fn hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JsonError::Truncated);
        }
        let mut value = 0u16;
        for _ in 0..4 {
            let byte = self.bytes[self.pos];
            self.pos += 1;
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(JsonError::BadString),
            };
            value = (value << 4) | u16::from(digit);
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let int_start = self.pos;
        while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == int_start {
            return Err(JsonError::BadSyntax);
        }
        // Leading zeroes are not valid JSON except a single zero.
        if self.pos - int_start > 1 && self.bytes[int_start] == b'0' {
            return Err(JsonError::BadNumber);
        }
        let mut float = false;
        if self.bytes.get(self.pos) == Some(&b'.') {
            float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(JsonError::BadNumber);
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e') | Some(b'E')) {
            float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(JsonError::BadNumber);
            }
        }
        let text =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| JsonError::BadNumber)?;
        if !float {
            if let Ok(value) = text.parse::<i64>() {
                return Ok(Value::Int(value));
            }
        }
        let value: f64 = text.parse().map_err(|_| JsonError::BadNumber)?;
        if !value.is_finite() {
            return Err(JsonError::BadNumber);
        }
        Ok(Value::Float(value))
    }

    fn skip_ws(&mut self) {
        while matches!(
            self.bytes.get(self.pos),
            Some(b' ') | Some(b'\n') | Some(b'\r') | Some(b'\t')
        ) {
            self.pos += 1;
        }
    }
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn parses_scalars_arrays_and_objects() {
        assert_eq!(parse("null").unwrap(), Value::Null);
        assert_eq!(parse(" true ").unwrap(), Value::Bool(true));
        assert_eq!(parse("-42").unwrap(), Value::Int(-42));
        assert_eq!(parse("1.25e2").unwrap(), Value::Float(125.0));
        assert_eq!(
            parse(r#"[1,"a",false,null,{"b":2}]"#).unwrap(),
            Value::array(vec![
                Value::Int(1),
                Value::string("a"),
                Value::Bool(false),
                Value::Null,
                Value::object([("b", Value::Int(2))]),
            ])
        );
    }

    #[test]
    fn escapes_and_unicode() {
        assert_eq!(
            parse(r#""a\nb\t\u0041""#).unwrap(),
            Value::string("a\nb\tA")
        );
        assert_eq!(parse(r#""\ud83d\ude00""#).unwrap(), Value::string("😀"));
        assert_eq!(parse(r#""é""#).unwrap(), Value::string("é"));
        assert_eq!(parse(r#""\/""#).unwrap(), Value::string("/"));
    }

    #[test]
    fn round_trips_generated_value() {
        let value = Value::object([
            ("a", Value::array(vec![Value::Int(1), Value::Float(2.5)])),
            ("s", Value::string("quote\" newline\n")),
        ]);
        let text = value.to_string();
        assert_eq!(parse(&text).unwrap(), value);
    }

    #[test]
    fn rejects_malformed_documents() {
        for bad in [
            "",
            "{",
            "[1,",
            "{\"a\":}",
            "tru",
            "01",
            "1.",
            "1e",
            "\"",
            "\"\\x\"",
            "\"\u{1}\"",
            "[1]x",
            "{\"a\" 1}",
            "nan",
            "+1",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse("[1,]"), Err(JsonError::BadSyntax));
        assert_eq!(parse("{\"a\":1,}"), Err(JsonError::BadSyntax));
        assert_eq!(parse("\"\\ud800\""), Err(JsonError::BadString));
    }

    #[test]
    fn enforces_limits() {
        let deep = "[".repeat(40) + &"]".repeat(40);
        assert_eq!(parse(&deep), Err(JsonError::TooDeep));
        let big = format!("[{}]", "1,".repeat(1100) + "1");
        assert_eq!(parse(&big), Err(JsonError::TooManyItems));
        assert_eq!(
            parse(&" ".repeat(MAX_JSON_INPUT + 1)),
            Err(JsonError::TooLarge)
        );
    }

    #[test]
    fn rejects_non_finite_numbers() {
        assert_eq!(parse("1e999").unwrap_err(), JsonError::BadNumber);
        assert_eq!(parse("-1e999").unwrap_err(), JsonError::BadNumber);
    }
}
