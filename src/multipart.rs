//! Splits recorded multipart bodies into one file per part:
//! `<base>.req.body.001[.<field>][.<ext>]`, nested multiparts as `.002.001...`.

use std::borrow::Cow;
use std::fs;
use std::path::Path;

use base64::Engine;
use memchr::memmem;

use crate::mime;
use crate::recorder::with_suffix;

const MAX_DEPTH: usize = 4;
const MAX_PARTS: usize = 1000;
const MAX_FIELD_NAME: usize = 20;
const MAX_FILENAME_EXT: usize = 10;

/// The boundary of a `multipart/*` Content-Type, if it is one.
pub fn boundary(content_type: &str) -> Option<String> {
    let (mime, rest) = content_type.split_once(';')?;
    if !mime.trim().to_ascii_lowercase().starts_with("multipart/") {
        return None;
    }
    params(rest)
        .into_iter()
        .find(|(k, _)| k == "boundary")
        .map(|(_, v)| v)
        .filter(|b| !b.is_empty() && b.len() <= 200)
}

/// Splits the multipart body in `path` into files next to `base`.
/// `kind` is `.req.body` or `.res.body`.
pub fn split_file(path: &Path, boundary: &str, base: &Path, kind: &str) {
    match fs::read(path) {
        Ok(data) => write_parts(&data, boundary, base, kind, 0),
        Err(e) => eprintln!("roxy: cannot read {}: {e}", path.display()),
    }
}

fn write_parts(data: &[u8], boundary: &str, base: &Path, prefix: &str, depth: usize) {
    for (i, part) in parse(data, boundary)
        .into_iter()
        .enumerate()
        .take(MAX_PARTS)
    {
        let index = format!("{prefix}.{:03}", i + 1);
        let content_type = header(&part.headers, "content-type");

        let mut body = Cow::Borrowed(part.body);
        if header(&part.headers, "content-transfer-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("base64"))
        {
            let compact: Vec<u8> = part
                .body
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(compact) {
                body = Cow::Owned(decoded);
            }
        }

        if depth < MAX_DEPTH
            && let Some(inner) = content_type.and_then(self::boundary)
        {
            write_parts(&body, &inner, base, &index, depth + 1);
            continue;
        }

        let disposition = header(&part.headers, "content-disposition")
            .map(params)
            .unwrap_or_default();
        let param = |key: &str| {
            disposition
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };

        let mut suffix = index;
        if let Some(name) = param("name").map(field_name).filter(|n| !n.is_empty()) {
            suffix.push('.');
            suffix.push_str(&name);
        }
        let filename = param("filename").or_else(|| param("filename*"));
        if let Some(ext) = part_extension(content_type, filename) {
            suffix.push('.');
            suffix.push_str(&ext);
        }
        let out = with_suffix(base, &suffix);
        if let Err(e) = fs::write(&out, &body) {
            eprintln!("roxy: cannot write {}: {e}", out.display());
        }
    }
}

/// Extension from the part's Content-Type; for a missing or generic
/// (`application/octet-stream`) type, from the uploaded file name instead.
fn part_extension(content_type: Option<&str>, filename: Option<&str>) -> Option<String> {
    let generic = content_type.is_none_or(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/octet-stream")
    });
    if !generic && let Some(ext) = content_type.and_then(mime::extension_for) {
        return Some(ext.to_string());
    }
    if let Some((_, ext)) = filename.and_then(|f| f.rsplit_once('.'))
        && !ext.is_empty()
        && ext.len() <= MAX_FILENAME_EXT
        && ext.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some(ext.to_ascii_lowercase());
    }
    content_type
        .and_then(mime::extension_for)
        .map(str::to_string)
}

/// Form field name for file names: `[A-Za-z0-9]` kept, the rest `-`, max 20.
fn field_name(name: &str) -> String {
    crate::recorder::escape(name, MAX_FIELD_NAME)
}

struct Part<'a> {
    headers: Vec<(String, String)>,
    body: &'a [u8],
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn parse<'a>(data: &'a [u8], boundary: &str) -> Vec<Part<'a>> {
    let delim = format!("--{boundary}");
    let next_delim = format!("\n--{boundary}");
    let next_finder = memmem::Finder::new(next_delim.as_bytes());
    let mut parts = Vec::new();

    let mut pos = if data.starts_with(delim.as_bytes()) {
        0
    } else {
        match next_finder.find(data) {
            Some(i) => i + 1,
            None => return parts,
        }
    };
    loop {
        let mut p = pos + delim.len();
        if data[p..].starts_with(b"--") {
            break; // closing delimiter
        }
        // Rest of the delimiter line (transport padding).
        let Some(nl) = memchr::memchr(b'\n', &data[p..]) else {
            break;
        };
        p += nl + 1;

        let mut headers = Vec::new();
        loop {
            let Some(nl) = memchr::memchr(b'\n', &data[p..]) else {
                return parts;
            };
            let line = trim_cr(&data[p..p + nl]);
            p += nl + 1;
            if line.is_empty() {
                break;
            }
            if let Some(colon) = line.iter().position(|&b| b == b':') {
                headers.push((
                    String::from_utf8_lossy(&line[..colon]).trim().to_string(),
                    String::from_utf8_lossy(&line[colon + 1..])
                        .trim()
                        .to_string(),
                ));
            }
        }

        match next_finder.find(&data[p..]) {
            Some(i) => {
                let nl = p + i;
                let end = if nl > p && data[nl - 1] == b'\r' {
                    nl - 1
                } else {
                    nl
                };
                parts.push(Part {
                    headers,
                    body: &data[p..end],
                });
                pos = nl + 1;
            }
            None => {
                // Truncated body: keep what is there.
                parts.push(Part {
                    headers,
                    body: &data[p..],
                });
                break;
            }
        }
    }
    parts
}

/// Parses `key=value; key="quoted value"` parameter lists (keys lowercased).
pub fn params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while chars.next_if(|c| *c == ';' || c.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(c) = chars.next_if(|c| *c != '=' && *c != ';') {
            key.push(c);
        }
        let mut value = String::new();
        if chars.next_if_eq(&'=').is_some() {
            while chars.next_if(|c| c.is_whitespace()).is_some() {}
            if chars.next_if_eq(&'"').is_some() {
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => value.extend(chars.next()),
                        '"' => break,
                        c => value.push(c),
                    }
                }
                while chars.next_if(|c| *c != ';').is_some() {}
            } else {
                while let Some(c) = chars.next_if(|c| *c != ';') {
                    value.push(c);
                }
                value = value.trim().to_string();
            }
        }
        out.push((key.trim().to_ascii_lowercase(), value));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_params() {
        let p = params(r#"form-data; name="my field"; filename="a \"b\".XLSX""#);
        assert_eq!(p[1], ("name".into(), "my field".into()));
        assert_eq!(p[2], ("filename".into(), "a \"b\".XLSX".into()));
        assert_eq!(
            boundary("multipart/form-data; boundary=----abc"),
            Some("----abc".into())
        );
        assert_eq!(
            boundary("multipart/mixed; boundary=\"x y\""),
            Some("x y".into())
        );
        assert_eq!(boundary("application/json; boundary=x"), None);
    }

    #[test]
    fn splits_parts() {
        let dir = std::env::temp_dir().join(format!("roxy-mp-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let body = concat!(
            "preamble\r\n",
            "--XX\r\n",
            "Content-Disposition: form-data; name=\"title\"\r\n\r\n",
            "hello\r\n",
            "--XX\r\n",
            "Content-Disposition: form-data; name=\"attachment file #1\"; filename=\"report.XLSX\"\r\n",
            "Content-Type: application/octet-stream\r\n\r\n",
            "PK\x03\x04\r\n",
            "--XX\r\n",
            "Content-Type: application/json\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "eyJhIjox\r\nfQ==\r\n",
            "--XX\r\n",
            "Content-Type: multipart/mixed; boundary=YY\r\n\r\n",
            "--YY\r\nContent-Type: text/html\r\n\r\n<p>x</p>\r\n--YY--\r\n",
            "--XX--\r\nepilogue",
        );
        let path = dir.join("b.req.body");
        fs::write(&path, body).unwrap();
        split_file(&path, "XX", &dir.join("b"), ".req.body");

        let read = |n: &str| fs::read_to_string(dir.join(n)).unwrap();
        assert_eq!(read("b.req.body.001.title"), "hello");
        assert_eq!(read("b.req.body.002.attachment-file--1.xlsx"), "PK\x03\x04");
        assert_eq!(read("b.req.body.003.json"), "{\"a\":1}");
        assert_eq!(read("b.req.body.004.001.html"), "<p>x</p>");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 5);
        fs::remove_dir_all(dir).ok();
    }
}
