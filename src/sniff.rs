//! Guesses a file extension from content, for data without a useful
//! Content-Type (WebSocket messages, untyped or octet-stream bodies).

use memchr::memmem;

/// Tries, in order: known file signatures, text formats, protobuf.
/// `complete` is false when `data` is only the start of a larger body.
pub fn sniff(data: &[u8], complete: bool) -> Option<&'static str> {
    signature(data)
        .or_else(|| text(data, complete))
        .or_else(|| (complete && protobuf(data)).then_some("pb"))
}

/// File signatures ("magic numbers").
pub fn signature(d: &[u8]) -> Option<&'static str> {
    let at = |off: usize, m: &[u8]| d.len() >= off + m.len() && &d[off..off + m.len()] == m;
    let ext = match () {
        _ if at(0, b"\x89PNG\r\n\x1a\n") => "png",
        _ if at(0, b"\xff\xd8\xff") => "jpg",
        _ if at(0, b"GIF87a") || at(0, b"GIF89a") => "gif",
        _ if at(0, b"RIFF") && at(8, b"WEBP") => "webp",
        _ if at(0, b"RIFF") && at(8, b"WAVE") => "wav",
        _ if at(0, b"\x00\x00\x01\x00") => "ico",
        _ if at(0, b"%PDF-") => "pdf",
        _ if at(0, b"PK\x03\x04") => zip_kind(d),
        _ if at(0, b"\x1f\x8b") => "gz",
        _ if at(0, b"\x28\xb5\x2f\xfd") => "zst",
        _ if at(0, b"BZh") => "bz2",
        _ if at(0, b"\xfd7zXZ\x00") => "xz",
        _ if at(0, b"7z\xbc\xaf\x27\x1c") => "7z",
        _ if at(257, b"ustar") => "tar",
        _ if at(0, b"\x00asm") => "wasm",
        _ if at(0, b"wOFF") => "woff",
        _ if at(0, b"wOF2") => "woff2",
        _ if at(0, b"OggS") => "ogg",
        _ if at(0, b"ID3") => "mp3",
        _ if at(0, b"fLaC") => "flac",
        _ if at(0, b"\x1a\x45\xdf\xa3") => "webm",
        _ if at(4, b"ftyp") => match d.get(8..12) {
            Some(b"avif") => "avif",
            Some(b"heic" | b"heix" | b"mif1") => "heic",
            Some(b"qt  ") => "mov",
            Some(b"M4A ") => "m4a",
            _ => "mp4",
        },
        _ if at(0, b"SQLite format 3\x00") => "sqlite",
        _ if at(0, b"\x7fELF") => "elf",
        _ => return None,
    };
    Some(ext)
}

/// Office documents and EPUBs are zip files; tell them apart by their entries.
fn zip_kind(d: &[u8]) -> &'static str {
    let head = &d[..d.len().min(64 * 1024)];
    let has = |s: &str| memmem::find(head, s.as_bytes()).is_some();
    if head.len() > 30 && head[30..].starts_with(b"mimetypeapplication/epub+zip") {
        "epub"
    } else if has("xl/") {
        "xlsx"
    } else if has("word/") {
        "docx"
    } else if has("ppt/") {
        "pptx"
    } else {
        "zip"
    }
}

/// UTF-8 text: json, xml, svg, html or txt. `None` for binary data.
pub fn text(d: &[u8], complete: bool) -> Option<&'static str> {
    let s = match std::str::from_utf8(d) {
        Ok(s) => s,
        // A prefix may end in the middle of a character.
        Err(e) if !complete && e.valid_up_to() + 4 > d.len() => {
            std::str::from_utf8(&d[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    if s.chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r' | '\x0c'))
    {
        return None;
    }
    let t = s.trim_start_matches('\u{feff}').trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        let json = if complete {
            serde_json::from_str::<serde::de::IgnoredAny>(s.trim_start_matches('\u{feff}')).is_ok()
        } else {
            true
        };
        if json {
            return Some("json");
        }
    }
    let lower: String = t.chars().take(256).collect::<String>().to_ascii_lowercase();
    if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
        return Some("svg");
    }
    if lower.starts_with("<?xml") {
        return Some("xml");
    }
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return Some("html");
    }
    Some("txt")
}

/// True if `d` parses completely as a protobuf message (wire format).
pub fn protobuf(mut d: &[u8]) -> bool {
    fn varint(d: &[u8]) -> Option<(u64, usize)> {
        let mut v = 0u64;
        for (i, &b) in d.iter().take(10).enumerate() {
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Some((v, i + 1));
            }
        }
        None
    }
    if d.len() < 2 {
        return false;
    }
    while !d.is_empty() {
        let Some((key, n)) = varint(d) else {
            return false;
        };
        d = &d[n..];
        let field = key >> 3;
        if field == 0 || field > (1 << 29) - 1 {
            return false;
        }
        let skip = match key & 7 {
            0 => match varint(d) {
                Some((_, n)) => n,
                None => return false,
            },
            1 => 8,
            2 => match varint(d) {
                Some((len, n)) if len <= (d.len() - n) as u64 => n + len as usize,
                _ => return false,
            },
            5 => 4,
            _ => return false, // groups (3, 4) are obsolete; 6, 7 are invalid
        };
        if skip > d.len() {
            return false;
        }
        d = &d[skip..];
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_formats() {
        assert_eq!(sniff(b"\x89PNG\r\n\x1a\n....", true), Some("png"));
        assert_eq!(
            sniff(b"PK\x03\x04....[Content_Types].xml...xl/workbook.xml", true),
            Some("xlsx")
        );
        assert_eq!(sniff(br#" {"a": [1, 2]}"#, true), Some("json"));
        assert_eq!(sniff(b"{not json", true), Some("txt"));
        assert_eq!(sniff(b"{\"truncated\": ", false), Some("json"));
        assert_eq!(sniff(b"<?xml version=\"1.0\"?><a/>", true), Some("xml"));
        assert_eq!(sniff(b"<!DOCTYPE html><html>", true), Some("html"));
        assert_eq!(sniff(b"hello world\n", true), Some("txt"));
        // field 1 (varint) = 150, field 2 (bytes) = "testing"
        assert_eq!(sniff(b"\x08\x96\x01\x12\x07testing", true), Some("pb"));
        assert_eq!(sniff(b"\x00\x01\x02\xff\xfe", true), None);
        assert_eq!(sniff(b"\x0a\x05ab", true), None); // length overruns
    }
}
