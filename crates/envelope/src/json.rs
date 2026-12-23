//! Strict JSON parsing (spec sec. 2.6) and canonical encoding (spec sec. 2.2).
//!
//! Rejects byte-order marks, invalid UTF-8, duplicate keys, non-ASCII keys,
//! fractions, exponents, `-0`, integers outside `-(2^53 - 1)..=(2^53 - 1)`,
//! unpaired surrogates, and trailing content.

use std::collections::BTreeMap;
use std::fmt;

/// Largest integer magnitude allowed in hashed or signed values (spec sec. 2.1).
pub const MAX_SAFE_INT: i64 = (1i64 << 53) - 1;
/// Nesting limit, so hostile input cannot exhaust the stack.
pub const MAX_DEPTH: usize = 128;

/// A JSON value restricted to the Envelope value types (spec sec. 2.1).
///
/// Objects are kept in a `BTreeMap`, whose byte-wise key order is the canonical order
/// because keys are ASCII.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<Value>),
    Obj(BTreeMap<String, Value>),
}

/// Why a document was rejected, with the byte offset where the problem was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonError {
    pub offset: usize,
    pub reason: &'static str,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.reason, self.offset)
    }
}

impl std::error::Error for JsonError {}

/// Parse a document strictly (spec sec. 2.6).
pub fn parse(bytes: &[u8]) -> Result<Value, JsonError> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JsonError { offset: 0, reason: "byte-order mark" });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| JsonError {
        offset: e.valid_up_to(),
        reason: "invalid UTF-8",
    })?;
    let mut p = Parser { s: text.as_bytes(), i: 0 };
    p.ws();
    let v = p.value(0)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(p.err("trailing content"));
    }
    Ok(v)
}

/// Parse a UTF-8 string strictly.
pub fn parse_str(text: &str) -> Result<Value, JsonError> {
    parse(text.as_bytes())
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn err(&self, reason: &'static str) -> JsonError {
        JsonError { offset: self.i, reason }
    }

    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn expect_lit(&mut self, lit: &[u8], v: Value) -> Result<Value, JsonError> {
        if self.s[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(v)
        } else {
            Err(self.err("invalid literal"))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, JsonError> {
        if depth > MAX_DEPTH {
            return Err(self.err("nesting too deep"));
        }
        match self.peek() {
            None => Err(self.err("unexpected end")),
            Some(b'n') => self.expect_lit(b"null", Value::Null),
            Some(b't') => self.expect_lit(b"true", Value::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", Value::Bool(false)),
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b'[') => self.array(depth),
            Some(b'{') => self.object(depth),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            Some(_) => Err(self.err("unexpected character")),
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Value::Arr(out));
        }
        loop {
            self.ws();
            out.push(self.value(depth + 1)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Arr(out));
                }
                _ => return Err(self.err("expected ',' or ']'")),
            }
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, JsonError> {
        self.i += 1;
        let mut out = BTreeMap::new();
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Obj(out));
        }
        loop {
            self.ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected key"));
            }
            let key_at = self.i;
            let key = self.string()?;
            if !key.is_ascii() {
                return Err(JsonError { offset: key_at, reason: "non-ASCII key" });
            }
            self.ws();
            if self.peek() != Some(b':') {
                return Err(self.err("expected ':'"));
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            if out.insert(key, v).is_some() {
                return Err(JsonError { offset: key_at, reason: "duplicate key" });
            }
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Obj(out));
                }
                _ => return Err(self.err("expected ',' or '}'")),
            }
        }
    }

    fn number(&mut self) -> Result<Value, JsonError> {
        let start = self.i;
        let neg = self.peek() == Some(b'-');
        if neg {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.i += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err("leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.i += 1;
                }
            }
            _ => return Err(self.err("invalid number")),
        }
        if matches!(self.peek(), Some(b'.') | Some(b'e') | Some(b'E')) {
            return Err(self.err("fraction or exponent"));
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).expect("ascii digits");
        if text == "-0" {
            return Err(JsonError { offset: start, reason: "negative zero" });
        }
        // At most 16 digits fit below 2^53; longer runs are out of range.
        let digits = if neg { text.len() - 1 } else { text.len() };
        if digits > 16 {
            return Err(JsonError { offset: start, reason: "integer out of range" });
        }
        let n: i64 = text.parse().map_err(|_| JsonError { offset: start, reason: "integer out of range" })?;
        if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&n) {
            return Err(JsonError { offset: start, reason: "integer out of range" });
        }
        Ok(Value::Int(n))
    }

    fn hex4(&mut self) -> Result<u16, JsonError> {
        if self.i + 4 > self.s.len() {
            return Err(self.err("short \\u escape"));
        }
        let mut v: u16 = 0;
        for k in 0..4 {
            let c = self.s[self.i + k];
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return Err(self.err("invalid \\u escape")),
            };
            v = (v << 4) | d as u16;
        }
        self.i += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, JsonError> {
        self.i += 1; // opening quote
        let mut out = String::new();
        loop {
            let c = match self.peek() {
                None => return Err(self.err("unterminated string")),
                Some(c) => c,
            };
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let e = self.peek().ok_or_else(|| self.err("unterminated escape"))?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.s[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(self.err("unpaired surrogate"));
                                    }
                                    0x10000 + (((hi as u32) - 0xD800) << 10) + ((lo as u32) - 0xDC00)
                                } else {
                                    return Err(self.err("unpaired surrogate"));
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(self.err("unpaired surrogate"));
                            } else {
                                hi as u32
                            };
                            out.push(char::from_u32(cp).ok_or_else(|| self.err("invalid code point"))?);
                        }
                        _ => return Err(self.err("invalid escape")),
                    }
                }
                0x00..=0x1F => return Err(self.err("control character in string")),
                _ => {
                    // Copy one UTF-8 scalar (input is already valid UTF-8).
                    let len = utf8_len(c);
                    let chunk = std::str::from_utf8(&self.s[self.i..self.i + len]).expect("valid utf-8");
                    out.push_str(chunk);
                    self.i += len;
                }
            }
        }
    }
}

fn utf8_len(first: u8) -> usize {
    match first {
        0x00..=0x7F => 1,
        0xC0..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    }
}

/// Canonical bytes of a value (spec sec. 2.2). Fails if the value breaks sec. 2.1.
pub fn canonical(v: &Value) -> Result<Vec<u8>, JsonError> {
    let mut out = Vec::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut Vec<u8>) -> Result<(), JsonError> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Int(n) => {
            if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(n) {
                return Err(JsonError { offset: 0, reason: "integer out of range" });
            }
            out.extend_from_slice(n.to_string().as_bytes());
        }
        Value::Str(s) => write_string(s, out),
        Value::Arr(a) => {
            out.push(b'[');
            for (k, item) in a.iter().enumerate() {
                if k > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Obj(m) => {
            out.push(b'{');
            for (k, (key, item)) in m.iter().enumerate() {
                if !key.is_ascii() {
                    return Err(JsonError { offset: 0, reason: "non-ASCII key" });
                }
                if k > 0 {
                    out.push(b',');
                }
                write_string(key, out);
                out.push(b':');
                write_canonical(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

// Convenience accessors used across the crate.

impl Value {
    pub fn as_obj(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Obj(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_obj_mut(&mut self) -> Option<&mut BTreeMap<String, Value>> {
        match self {
            Value::Obj(m) => Some(m),
            _ => None,
        }
    }
    pub fn as_arr(&self) -> Option<&Vec<Value>> {
        match self {
            Value::Arr(a) => Some(a),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(n) => Some(*n),
            _ => None,
        }
    }
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }
    /// Member lookup on an object; `None` for non-objects or absent keys.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_obj().and_then(|m| m.get(key))
    }
    /// Follow a dotted path such as `collector.key_id`.
    pub fn path(&self, dotted: &str) -> Option<&Value> {
        let mut cur = self;
        for part in dotted.split('.') {
            cur = cur.get(part)?;
        }
        Some(cur)
    }
    /// Canonical bytes; panics if the value violates sec. 2.1.
    pub fn to_canonical(&self) -> Vec<u8> {
        canonical(self).expect("value satisfies spec sec. 2.1")
    }
    pub fn to_canonical_string(&self) -> String {
        String::from_utf8(self.to_canonical()).expect("canonical JSON is UTF-8")
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Str(s.to_string())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Str(s)
    }
}
impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Value::Int(n)
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

/// Build an object from (key, value) pairs.
pub fn obj<I, K>(pairs: I) -> Value
where
    I: IntoIterator<Item = (K, Value)>,
    K: Into<String>,
{
    Value::Obj(pairs.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

/// Check that a string is a decimal string (spec sec. 2.3).
pub fn is_decimal_string(s: &str) -> bool {
    if s == "-0" {
        return false;
    }
    let b = s.as_bytes();
    let mut i = 0;
    if b.first() == Some(&b'-') {
        i = 1;
    }
    if i >= b.len() {
        return false;
    }
    if b[i] == b'0' {
        i += 1;
    } else if b[i].is_ascii_digit() {
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    } else {
        return false;
    }
    if i == b.len() {
        return true;
    }
    if b[i] != b'.' {
        return false;
    }
    i += 1;
    let frac_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i == b.len() && i > frac_start && b[b.len() - 1] != b'0'
}

/// Check the timestamp form `YYYY-MM-DDTHH:MM:SSZ` (spec sec. 2.4) and return seconds
/// since the Unix epoch.
pub fn parse_timestamp(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = &s[r];
        if t.bytes().all(|c| c.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let mdays = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if d < 1 || d > mdays[(mo - 1) as usize] {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

/// Format seconds since the Unix epoch as a spec sec. 2.4 timestamp.
pub fn format_timestamp(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, (rem % 3600) / 60, rem % 60)
}

// Howard Hinnant's civil-date algorithms.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rej(s: &str) -> &'static str {
        parse_str(s).unwrap_err().reason
    }

    #[test]
    fn canonical_example_from_cem_vectors() {
        let v = parse_str("{\"b\":[1,true,null],\"a\":\"ç\\t\"}").unwrap();
        assert_eq!(v.to_canonical_string(), "{\"a\":\"ç\\t\",\"b\":[1,true,null]}");
    }

    #[test]
    fn strictness() {
        assert_eq!(rej("{\"a\":1,\"a\":2}"), "duplicate key");
        assert_eq!(rej("1.0"), "fraction or exponent");
        assert_eq!(rej("1e3"), "fraction or exponent");
        assert_eq!(rej("-0"), "negative zero");
        assert_eq!(rej("9007199254740992"), "integer out of range");
        assert!(parse_str("9007199254740991").is_ok());
        assert!(parse_str("-9007199254740991").is_ok());
        assert_eq!(rej("01"), "leading zero");
        assert_eq!(rej("\"\\ud800\""), "unpaired surrogate");
        assert_eq!(rej("\"\\udc00\""), "unpaired surrogate");
        assert_eq!(rej("{\"é\":1}"), "non-ASCII key");
        assert_eq!(rej("1 2"), "trailing content");
        assert_eq!(rej("\"a\u{1}\""), "control character in string");
        assert_eq!(parse(b"\xEF\xBB\xBF1").unwrap_err().reason, "byte-order mark");
        assert_eq!(parse(b"\"\xC0\x80\"").unwrap_err().reason, "invalid UTF-8");
        assert_eq!(parse(b"\"\xED\xA0\x80\"").unwrap_err().reason, "invalid UTF-8");
        assert_eq!(canonical(&Value::Int(i64::MIN)).unwrap_err().reason, "integer out of range");
        assert_eq!(canonical(&Value::Int(i64::MAX)).unwrap_err().reason, "integer out of range");
    }

    #[test]
    fn escapes_round_trip() {
        let v = parse_str("\"\\u0001\\u001f\\u007f/\\/\\u2028\\ud83d\\ude00\"").unwrap();
        assert_eq!(v.to_canonical_string(), "\"\\u0001\\u001f\u{7f}//\u{2028}😀\"");
    }

    #[test]
    fn decimals_and_times() {
        for ok in ["0", "-1", "1.5", "690.5", "2619", "-0.25"] {
            assert!(is_decimal_string(ok), "{ok}");
        }
        for bad in ["-0", "1.50", "1e3", " 5", "NaN", "01", "1.", ".5", "+1", ""] {
            assert!(!is_decimal_string(bad), "{bad}");
        }
        let t = parse_timestamp("2026-10-16T00:01:00Z").unwrap();
        assert_eq!(format_timestamp(t), "2026-10-16T00:01:00Z");
        assert!(parse_timestamp("2026-02-30T00:00:00Z").is_none());
        assert!(parse_timestamp("2024-02-29T23:59:59Z").is_some());
        assert_eq!(parse_timestamp("1970-01-01T00:00:00Z"), Some(0));
    }
}
