//! Tolerant JSON / JSON5 parser & serializer (zero external dependencies).
//! Handles UTF-8 BOM, `//` line comments, `/* */` block comments, and trailing commas
//! commonly found in SMAPI `manifest.json`, `config.json`, and `touch_overlay_config.json`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::error::{GardenError, Result};

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        self.as_f64().map(|n| n as i64)
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_object_mut(&mut self) -> Option<&mut BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    /// Case-insensitive object lookup (SMAPI manifests vary in key casing).
    pub fn get_ci(&self, key: &str) -> Option<&JsonValue> {
        let map = self.as_object()?;
        if let Some(v) = map.get(key) {
            return Some(v);
        }
        map.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        write_json(self, &mut out, None, 0);
        out
    }

    pub fn to_json_pretty(&self) -> String {
        let mut out = String::new();
        write_json(self, &mut out, Some(2), 0);
        out
    }
}

/// Strips one or more leading UTF-8 BOM sequences (`EF BB BF`).
pub fn strip_utf8_bom(bytes: &[u8]) -> &[u8] {
    let mut s = bytes;
    while s.len() >= 3 && s[0] == 0xEF && s[1] == 0xBB && s[2] == 0xBF {
        s = &s[3..];
    }
    s
}

/// Returns `true` if a comma at `comma_idx` is followed only by whitespace and/or JSON5 comments
/// before a closing `}` or `]`.
fn is_trailing_comma(input: &str, bytes: &[u8], comma_idx: usize) -> bool {
    let mut k = comma_idx + 1;
    while k < bytes.len() {
        let b = bytes[k];
        if b.is_ascii_whitespace() {
            k += 1;
            continue;
        }
        if b == b'/' && k + 1 < bytes.len() {
            if bytes[k + 1] == b'/' {
                k += 2;
                while k < bytes.len() && bytes[k] != b'\n' {
                    k += 1;
                }
                continue;
            }
            if bytes[k + 1] == b'*' {
                k += 2;
                while k + 1 < bytes.len() && !(bytes[k] == b'*' && bytes[k + 1] == b'/') {
                    k += 1;
                }
                k = (k + 2).min(bytes.len());
                continue;
            }
        }
        if b >= 0x80 {
            if let Some(ch) = input[k..].chars().next() {
                if ch.is_whitespace() {
                    k += ch.len_utf8();
                    continue;
                }
            }
        }
        return b == b'}' || b == b']';
    }
    false
}

/// Strips leading UTF-8 BOM, JSON5 comments (`//`, `/* */`), and trailing commas outside string
/// literals in a single pass over UTF-8 bytes with minimal allocations.
pub fn sanitize_json5(input: &str) -> String {
    let input = input.trim_start_matches('\u{FEFF}');
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut span_start = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                // Skip string literal in place; escapes keep `\"`, `//`, `/*`, `,` intact.
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => {
                            i = (i + 2).min(bytes.len());
                        }
                        b'"' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                out.push_str(&input[span_start..i]);
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                span_start = i;
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                out.push_str(&input[span_start..i]);
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                span_start = i;
            }
            b',' if is_trailing_comma(input, bytes, i) => {
                out.push_str(&input[span_start..i]);
                i += 1;
                span_start = i;
            }
            _ => {
                i += 1;
            }
        }
    }

    if span_start < bytes.len() {
        out.push_str(&input[span_start..]);
    }
    out
}

pub fn parse_json_bytes(raw: &[u8]) -> Result<JsonValue> {
    let clean = strip_utf8_bom(raw);
    let text = String::from_utf8_lossy(clean);
    parse_json(&text)
}

pub fn parse_json(input: &str) -> Result<JsonValue> {
    let sanitized = sanitize_json5(input);
    let mut parser = Parser::new(sanitized.as_bytes());
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos < parser.src.len() {
        return Err(GardenError::Json(format!(
            "Trailing characters at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.expect_lit(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(GardenError::Json(format!(
                "Unexpected byte '{}' at {}",
                c as char, self.pos
            ))),
            None => Err(GardenError::Json("Unexpected end of JSON".into())),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(GardenError::Json(format!(
                "Invalid literal at byte {}",
                self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(GardenError::Json(format!(
                    "Expected string key at byte {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(GardenError::Json(format!(
                    "Expected ':' at byte {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(GardenError::Json(format!(
                        "Expected ',' or '}}' at byte {}",
                        self.pos
                    )))
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue> {
        self.pos += 1; // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            let val = self.parse_value()?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(GardenError::Json(format!(
                        "Expected ',' or ']' at byte {}",
                        self.pos
                    )))
                }
            }
        }
        Ok(JsonValue::Array(arr))
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err(GardenError::Json("Unterminated escape".into()));
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.src.len() {
                            return Err(GardenError::Json("Incomplete \\u escape".into()));
                        }
                        let hex = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
                            .map_err(|_| GardenError::Json("Invalid \\u escape".into()))?;
                        let code = u16::from_str_radix(hex, 16)
                            .map_err(|_| GardenError::Json("Invalid \\u hex".into()))?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 6 <= self.src.len()
                                && &self.src[self.pos..self.pos + 2] == b"\\u"
                            {
                                let low_hex =
                                    std::str::from_utf8(&self.src[self.pos + 2..self.pos + 6])
                                        .map_err(|_| {
                                            GardenError::Json("Invalid surrogate".into())
                                        })?;
                                let low = u16::from_str_radix(low_hex, 16).map_err(|_| {
                                    GardenError::Json("Invalid surrogate hex".into())
                                })?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    self.pos += 6;
                                    let combined = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                    }
                                } else {
                                    return Err(GardenError::Json(
                                        "Invalid low surrogate in \\u escape".into(),
                                    ));
                                }
                            } else {
                                return Err(GardenError::Json(
                                    "Unpaired high surrogate in \\u escape".into(),
                                ));
                            }
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(GardenError::Json(
                                "Unpaired low surrogate in \\u escape".into(),
                            ));
                        } else if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        }
                    }
                    other => out.push(other as char),
                }
            } else {
                let start = self.pos;
                while self.pos < self.src.len() {
                    let c = self.src[self.pos];
                    if c == b'"' || c == b'\\' {
                        break;
                    }
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.src[start..self.pos])
                    .map_err(|_| GardenError::Json("Invalid UTF-8 in string".into()))?;
                out.push_str(chunk);
            }
        }
        Err(GardenError::Json("Unterminated string".into()))
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.src[start..self.pos])
            .map_err(|_| GardenError::Json("Invalid number".into()))?;
        let n: f64 = s
            .parse()
            .map_err(|_| GardenError::Json(format!("Invalid number '{s}'")))?;
        Ok(JsonValue::Number(n))
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_json(val: &JsonValue, out: &mut String, indent: Option<usize>, depth: usize) {
    match val {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(n) => {
            if n.is_finite() {
                if n.fract() == 0.0 && *n >= (i64::MIN as f64) && *n <= (i64::MAX as f64) {
                    let _ = write!(out, "{}", *n as i64);
                } else {
                    let _ = write!(out, "{n}");
                }
            } else {
                out.push_str("0");
            }
        }
        JsonValue::String(s) => write_escaped_str(s, out),
        JsonValue::Array(arr) => {
            if arr.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(sp) = indent {
                    out.push('\n');
                    for _ in 0..(depth + 1) * sp {
                        out.push(' ');
                    }
                }
                write_json(item, out, indent, depth + 1);
            }
            if let Some(sp) = indent {
                out.push('\n');
                for _ in 0..depth * sp {
                    out.push(' ');
                }
            }
            out.push(']');
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (k, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if let Some(sp) = indent {
                    out.push('\n');
                    for _ in 0..(depth + 1) * sp {
                        out.push(' ');
                    }
                }
                write_escaped_str(k, out);
                out.push(':');
                if indent.is_some() {
                    out.push(' ');
                }
                write_json(v, out, indent, depth + 1);
            }
            if let Some(sp) = indent {
                out.push('\n');
                for _ in 0..depth * sp {
                    out.push(' ');
                }
            }
            out.push('}');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nested_json5_bom_comments_and_trailing_commas() {
        let raw = "\u{FEFF}\u{FEFF}{\n\
            // Leading line comment\n\
            \"Name\": \"Garden Mod\",\n\
            /* Multi-line\n\
               block comment */\n\
            \"Nested\": {\n\
                \"List\": [\n\
                    1, // inline comment\n\
                    2, /* block before comma end */\n\
                ], // trailing comma after array\n\
                \"Flag\": true, /* trailing comma before comment */\n\
            },\n\
        }";

        // Test both parse_json (&str with BOM) and parse_json_bytes (&[u8] with UTF-8 BOM bytes)
        let val = parse_json(raw).unwrap();
        let val_bytes = parse_json_bytes(raw.as_bytes()).unwrap();
        assert_eq!(val, val_bytes);

        assert_eq!(val.get_ci("name").and_then(|v| v.as_str()), Some("Garden Mod"));
        let nested = val.get_ci("nested").unwrap();
        let list = nested.get_ci("list").and_then(|v| v.as_array()).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].as_i64(), Some(1));
        assert_eq!(list[1].as_i64(), Some(2));
        assert_eq!(nested.get_ci("flag").and_then(|v| v.as_bool()), Some(true));
    }

    #[test]
    fn test_escaped_quotes_with_comment_tokens_inside_strings() {
        let input = r#"{
            "url": "https://example.com/a/*not-a-comment*/b",
            "escaped": "quote \" // still inside string /* not a comment */ ,}",
            "backslash_before_quote": "ends with \\", // real comment here
            "trailing": ["a,]", "b,}"],
        }"#;

        let val = parse_json(input).unwrap();
        assert_eq!(
            val.get_ci("url").and_then(|v| v.as_str()),
            Some("https://example.com/a/*not-a-comment*/b")
        );
        assert_eq!(
            val.get_ci("escaped").and_then(|v| v.as_str()),
            Some("quote \" // still inside string /* not a comment */ ,}")
        );
        assert_eq!(
            val.get_ci("backslash_before_quote").and_then(|v| v.as_str()),
            Some("ends with \\")
        );
        let trailing = val.get_ci("trailing").and_then(|v| v.as_array()).unwrap();
        assert_eq!(trailing[0].as_str(), Some("a,]"));
        assert_eq!(trailing[1].as_str(), Some("b,}"));
    }

    #[test]
    fn test_unicode_surrogate_pairs_and_invalid_surrogates() {
        let input = r#"{
            "emoji": "\uD83D\uDE00",
            "music": "\uD834\uDD1E",
            "mixed": "Hi \uD83C\uDF3B Garden \u00E9!",
            "utf8_direct": "Vườn 🌻"
        }"#;
        let val = parse_json(input).unwrap();
        assert_eq!(val.get_ci("emoji").and_then(|v| v.as_str()), Some("😀"));
        assert_eq!(val.get_ci("music").and_then(|v| v.as_str()), Some("𝄞"));
        assert_eq!(
            val.get_ci("mixed").and_then(|v| v.as_str()),
            Some("Hi 🌻 Garden é!")
        );
        assert_eq!(
            val.get_ci("utf8_direct").and_then(|v| v.as_str()),
            Some("Vườn 🌻")
        );

        // Unpaired or malformed surrogates must return Err rather than panicking
        assert!(parse_json(r#"{"bad": "\uD800\u0041"}"#).is_err());
        assert!(parse_json(r#"{"bad": "\uD800"}"#).is_err());
        assert!(parse_json(r#"{"bad": "\uDC00"}"#).is_err());
    }

    #[test]
    fn test_pretty_print_and_compact_roundtrip() {
        let mut inner = BTreeMap::new();
        inner.insert("alpha".to_string(), JsonValue::Number(42.0));
        inner.insert("beta".to_string(), JsonValue::Number(3.5));
        inner.insert("empty_arr".to_string(), JsonValue::Array(vec![]));
        inner.insert("empty_obj".to_string(), JsonValue::Object(BTreeMap::new()));

        let mut root = BTreeMap::new();
        root.insert("null_val".to_string(), JsonValue::Null);
        root.insert("bool_val".to_string(), JsonValue::Bool(false));
        root.insert(
            "text".to_string(),
            JsonValue::String("line1\n\"quoted\"\\path\t🌻".to_string()),
        );
        root.insert(
            "items".to_string(),
            JsonValue::Array(vec![
                JsonValue::String("one".to_string()),
                JsonValue::Object(inner),
            ]),
        );

        let original = JsonValue::Object(root);
        let pretty = original.to_json_pretty();
        let compact = original.to_json_string();

        assert_eq!(parse_json(&pretty).unwrap(), original);
        assert_eq!(parse_json(&compact).unwrap(), original);
    }
}

