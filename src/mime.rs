//! Content-Type -> file extension mapping, based on Apache httpd's mime.types
//! (vendored in `assets/mime.types`, public domain).

use std::collections::HashMap;
use std::sync::OnceLock;

const MIME_TYPES: &str = include_str!("../assets/mime.types");

/// Corrections and additions to the Apache list: types it lacks and
/// types whose first-listed extension is not the most familiar one.
const OVERRIDES: &[(&str, &str)] = &[
    ("audio/mpeg", "mp3"),
    ("image/jpeg", "jpg"),
    ("image/vnd.microsoft.icon", "ico"),
    ("application/javascript", "js"),
    ("application/x-javascript", "js"),
    ("text/x-javascript", "js"),
    ("text/xml", "xml"),
    ("application/x-www-form-urlencoded", "txt"),
    ("text/event-stream", "txt"),
    ("application/x-ndjson", "jsonl"),
    ("application/ndjson", "jsonl"),
    ("application/jsonl", "jsonl"),
    ("application/json-seq", "json"),
    ("application/yaml", "yaml"),
    ("application/x-yaml", "yaml"),
    ("text/yaml", "yaml"),
    ("text/x-yaml", "yaml"),
    ("text/markdown", "md"),
    ("text/x-markdown", "md"),
    ("application/gzip", "gz"),
    ("application/x-gzip", "gz"),
    ("application/zstd", "zst"),
    ("application/protobuf", "pb"),
    ("application/x-protobuf", "pb"),
    ("application/vnd.google.protobuf", "pb"),
    ("application/graphql", "graphql"),
    ("application/graphql-response+json", "json"),
];

fn table() -> &'static HashMap<&'static str, &'static str> {
    static TABLE: OnceLock<HashMap<&'static str, &'static str>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut map = HashMap::new();
        for line in MIME_TYPES.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            if let (Some(mime), Some(ext)) = (parts.next(), parts.next()) {
                map.insert(mime, ext);
            }
        }
        map.extend(OVERRIDES.iter().copied());
        map
    })
}

/// Returns the file extension (without dot) for a `Content-Type` header value.
pub fn extension_for(content_type: &str) -> Option<&'static str> {
    let mime = content_type.split(';').next()?.trim().to_ascii_lowercase();
    if mime.is_empty() {
        return None;
    }
    if let Some(ext) = table().get(mime.as_str()) {
        return Some(ext);
    }
    // Structured syntax suffixes (RFC 6839), e.g. application/problem+json.
    if let Some((_, suffix)) = mime.rsplit_once('+') {
        match suffix {
            "json" => return Some("json"),
            "xml" => return Some("xml"),
            "yaml" => return Some("yaml"),
            "zip" => return Some("zip"),
            _ => {}
        }
    }
    mime.starts_with("text/").then_some("txt")
}

/// `application/octet-stream`: says nothing about the content.
pub fn is_generic(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/octet-stream")
}

/// Extension for a body left in its `Content-Encoding` (one coding).
pub fn encoding_extension(coding: &str) -> String {
    match coding {
        "gzip" | "x-gzip" => "gz".into(),
        "br" => "br".into(),
        "deflate" => "deflate".into(),
        "zstd" => "zst".into(),
        "compress" | "x-compress" => "Z".into(),
        other => crate::recorder::escape(other, 16),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_types() {
        assert_eq!(
            extension_for("application/json; charset=utf-8"),
            Some("json")
        );
        assert_eq!(extension_for("Text/HTML"), Some("html"));
        assert_eq!(
            extension_for("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            Some("xlsx")
        );
        assert_eq!(extension_for("image/jpeg"), Some("jpg"));
        assert_eq!(extension_for("application/javascript"), Some("js"));
        assert_eq!(extension_for("application/problem+json"), Some("json"));
        assert_eq!(extension_for("application/soap+xml"), Some("xml"));
        assert_eq!(extension_for("text/x-unknown"), Some("txt"));
        assert_eq!(extension_for("application/x-unknown"), None);
        assert_eq!(extension_for(""), None);
    }
}
