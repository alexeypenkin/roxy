//! Traffic recording: per-exchange files and the Apache-style access log.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Local};
use tokio::io::AsyncWriteExt;

use crate::{mime, multipart, sniff};

/// Most filesystems cap a file name at 255 bytes.
const MAX_FILE_NAME: usize = 255;
const MAX_METHOD: usize = 16;
const LONGEST_SUFFIX: &str = ".res.000.head";

pub struct Recorder {
    log_dir: PathBuf,
    session: String,
    max_path: usize,
    quiet: bool,
    counters: Mutex<HashMap<IpAddr, u32>>,
    access: Mutex<File>,
}

impl Recorder {
    pub fn new(log_dir: &Path, session: String, max_path: usize, quiet: bool) -> io::Result<Self> {
        fs::create_dir_all(log_dir)?;
        let log_dir = log_dir.canonicalize()?;
        let access = OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("access.log"))?;
        Ok(Self {
            log_dir,
            session,
            max_path,
            quiet,
            counters: Mutex::new(HashMap::new()),
            access: Mutex::new(access),
        })
    }

    pub fn log_dir(&self) -> &Path {
        &self.log_dir
    }

    pub fn session(&self) -> &str {
        &self.session
    }

    /// Allocates the next sequence number for `ip` and returns the file path
    /// prefix (without the `.req.head` etc. suffix) for this exchange.
    /// File names: `NNNN_<host>_<port>_<method>_<path>`.
    pub fn begin(
        &self,
        ip: IpAddr,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
    ) -> io::Result<PathBuf> {
        let dir = self.log_dir.join(ip_dir(ip)).join(&self.session);
        fs::create_dir_all(&dir)?;
        let seq = {
            let mut c = self.counters.lock().unwrap();
            let e = c.entry(ip).or_insert(0);
            *e += 1;
            *e
        };
        let prefix = format!(
            "{seq:04}_{}_{port}_{}_",
            escape_host(host),
            escape(method, MAX_METHOD)
        );
        let budget = MAX_FILE_NAME.saturating_sub(prefix.len() + LONGEST_SUFFIX.len());
        // Without the query string and the leading '/' ("/" itself becomes empty).
        let path = path.split('?').next().unwrap_or("");
        let path = path.strip_prefix('/').unwrap_or(path);
        let name = format!("{prefix}{}", escape(path, self.max_path.min(budget)));
        Ok(dir.join(name))
    }

    /// Writes a line in Apache "combined" log format.
    #[allow(clippy::too_many_arguments)]
    pub fn access(
        &self,
        ip: IpAddr,
        when: DateTime<Local>,
        request_line: &str,
        status: u16,
        bytes: Option<u64>,
        referer: Option<&str>,
        user_agent: Option<&str>,
    ) {
        let line = format!(
            "{} - - [{}] \"{}\" {} {} \"{}\" \"{}\"\n",
            ip.to_canonical(),
            when.format("%d/%b/%Y:%H:%M:%S %z"),
            quote(request_line),
            status,
            bytes.map(|b| b.to_string()).unwrap_or_else(|| "-".into()),
            quote(referer.unwrap_or("-")),
            quote(user_agent.unwrap_or("-")),
        );
        if let Err(e) = self.access.lock().unwrap().write_all(line.as_bytes()) {
            eprintln!("roxy: cannot write access.log: {e}");
        }
        if !self.quiet {
            print!("{line}");
        }
    }
}

fn ip_dir(ip: IpAddr) -> String {
    // ':' is not allowed in Windows file names.
    ip.to_canonical().to_string().replace(':', "_")
}

/// Replaces every character outside `[A-Za-z0-9]` with '-' and truncates.
pub fn escape(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(max)
        .collect()
}

/// Like [`escape`], but keeps '.' and '_' so host names stay readable.
pub fn escape_host(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// `base` + `suffix`; shortens the base name if needed so the file name
/// stays within the filesystem limit (the suffix is always kept intact).
pub fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let name = base.file_name().unwrap_or_default().to_string_lossy();
    let keep = MAX_FILE_NAME.saturating_sub(suffix.len());
    let mut cut = name.len().min(keep);
    while !name.is_char_boundary(cut) {
        cut -= 1;
    }
    base.with_file_name(format!("{}{suffix}", &name[..cut]))
}

/// Lazily-created file that receives a message body. Its name is
/// `<base><kind>[.<ext>]`, the extension derived from the Content-Type.
/// What to do with a recorded body once it is complete.
#[derive(Clone, Copy, Debug)]
pub struct BodyOptions {
    /// Undo gzip/deflate/br Content-Encoding.
    pub decode: bool,
    /// Split multipart bodies up to this size (bytes).
    pub multipart_max: u64,
}

pub struct BodySink {
    base: PathBuf,
    kind: String,
    content_type: Option<String>,
    suffix: String,
    sniff: bool,
    path: PathBuf,
    file: Option<tokio::io::BufWriter<tokio::fs::File>>,
    failed: bool,
}

impl BodySink {
    pub fn new(base: &Path, kind: &str, content_type: Option<&str>) -> Self {
        let mut suffix = kind.to_string();
        let ext = content_type.and_then(mime::extension_for);
        if let Some(ext) = ext {
            suffix.push('.');
            suffix.push_str(ext);
        }
        // No useful Content-Type: guess from the content once complete.
        let sniff = ext.is_none() || content_type.is_some_and(mime::is_generic);
        let path = with_suffix(base, &suffix);
        Self {
            base: base.to_path_buf(),
            kind: kind.to_string(),
            content_type: content_type.map(str::to_string),
            suffix,
            sniff,
            path,
            file: None,
            failed: false,
        }
    }

    pub async fn write(&mut self, data: &[u8]) {
        if data.is_empty() || self.failed {
            return;
        }
        if self.file.is_none() {
            match tokio::fs::File::create(&self.path).await {
                Ok(f) => self.file = Some(tokio::io::BufWriter::new(f)),
                Err(e) => return self.fail(e),
            }
        }
        if let Err(e) = self.file.as_mut().unwrap().write_all(data).await {
            self.fail(e);
        }
    }

    fn fail(&mut self, e: io::Error) {
        eprintln!("roxy: cannot write {}: {e}", self.path.display());
        self.failed = true;
        self.file = None;
    }

    /// Flushes the file, then post-processes it:
    /// * a Content-Encoding is decoded in place when `opts.decode` is set;
    ///   otherwise (or if decoding fails) the coding extensions are appended
    ///   instead, e.g. `.res.body.json.gz`;
    /// * a decoded multipart body no larger than `opts.multipart_max` is also
    ///   split into `.res.body.001[.<field>][.<ext>]` files.
    pub async fn finish(&mut self, content_encoding: Option<&str>, opts: BodyOptions) {
        let Some(mut f) = self.file.take() else {
            return;
        };
        if let Err(e) = f.flush().await {
            return self.fail(e);
        }
        drop(f);
        let codings = parse_codings(content_encoding.unwrap_or(""));
        let boundary = self.content_type.as_deref().and_then(multipart::boundary);
        if codings.is_empty() && boundary.is_none() && !self.sniff {
            return;
        }
        let exts: String = codings
            .iter()
            .map(|c| format!(".{}", mime::encoding_extension(c)))
            .collect();
        let encoded = with_suffix(&self.base, &format!("{}{exts}", self.suffix));
        let (mut path, base, kind) = (self.path.clone(), self.base.clone(), self.kind.clone());
        let sniff = self.sniff;
        let _ = tokio::task::spawn_blocking(move || {
            if !codings.is_empty() && !(opts.decode && decode_file(&path, &codings)) {
                if let Err(e) = fs::rename(&path, &encoded) {
                    eprintln!("roxy: cannot rename {}: {e}", path.display());
                }
                return;
            }
            if sniff && let Some(ext) = sniff_file(&path) {
                let sniffed = with_suffix(&base, &format!("{kind}.{ext}"));
                if sniffed != path {
                    match fs::rename(&path, &sniffed) {
                        Ok(()) => path = sniffed,
                        Err(e) => eprintln!("roxy: cannot rename {}: {e}", path.display()),
                    }
                }
            }
            if let Some(boundary) = boundary
                && fs::metadata(&path).is_ok_and(|m| m.len() <= opts.multipart_max)
            {
                multipart::split_file(&path, &boundary, &base, &kind);
            }
        })
        .await;
    }
}

/// Guesses the extension of a (decoded) body file from its content.
fn sniff_file(path: &Path) -> Option<&'static str> {
    const SNIFF_MAX: u64 = 16 << 20;
    let file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut data = Vec::new();
    file.take(SNIFF_MAX).read_to_end(&mut data).ok()?;
    sniff::sniff(&data, len <= SNIFF_MAX)
}

/// Content codings in the order they were applied, without `identity`.
fn parse_codings(content_encoding: &str) -> Vec<String> {
    content_encoding
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty() && e != "identity")
        .collect()
}

/// Decodes a body file in place. Returns false (file untouched) if a coding
/// is unknown or decoding fails.
fn decode_file(path: &Path, codings: &[String]) -> bool {
    let Ok(mut data) = fs::read(path) else {
        return false;
    };
    for coding in codings.iter().rev() {
        match decode(coding, &data) {
            Some(d) => data = d,
            None => return false,
        }
    }
    // Write-then-rename so readers never see a half-decoded file.
    let tmp = with_suffix(path, ".decoding");
    if let Err(e) = fs::write(&tmp, data).and_then(|_| fs::rename(&tmp, path)) {
        eprintln!("roxy: cannot write {}: {e}", path.display());
        let _ = fs::remove_file(&tmp);
    }
    true
}

fn decode(enc: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match enc {
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(data)
            .read_to_end(&mut out)
            .ok()?,
        "deflate" => match flate2::read::ZlibDecoder::new(data).read_to_end(&mut out) {
            Ok(n) => n,
            Err(_) => {
                out.clear();
                flate2::read::DeflateDecoder::new(data)
                    .read_to_end(&mut out)
                    .ok()?
            }
        },
        "br" => brotli::Decompressor::new(data, 4096)
            .read_to_end(&mut out)
            .ok()?,
        _ => return None,
    };
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_truncates() {
        assert_eq!(
            escape("/api/v1/users.json?id=5&x=a_b", 200),
            "-api-v1-users-json-id-5-x-a-b"
        );
        assert_eq!(escape_host("[::1]"), "---1-");
        assert_eq!(escape_host("api.example.com"), "api.example.com");
        assert_eq!(escape(&"/a".repeat(300), 200).len(), 200);
    }

    #[test]
    fn file_name_fits_filesystem_limit() {
        let dir = std::env::temp_dir().join(format!("roxy-test-{}", std::process::id()));
        let rec = Recorder::new(&dir, "s".into(), 200, true).unwrap();
        let host = "h".repeat(120);
        let p = rec
            .begin(
                "127.0.0.1".parse().unwrap(),
                &host,
                443,
                "GET",
                &"/x".repeat(300),
            )
            .unwrap();
        let name = with_suffix(&p, ".res.200.head");
        assert!(name.file_name().unwrap().len() <= 255);
        let p = rec
            .begin(
                "127.0.0.1".parse().unwrap(),
                "example.com",
                443,
                "POST",
                "/a.b",
            )
            .unwrap();
        assert!(p.ends_with("0002_example.com_443_POST_a-b"));
        let p = rec
            .begin("127.0.0.1".parse().unwrap(), "example.com", 443, "GET", "/")
            .unwrap();
        assert!(p.ends_with("0003_example.com_443_GET_"));
        let p = rec
            .begin(
                "127.0.0.1".parse().unwrap(),
                "example.com",
                443,
                "GET",
                "/?q=1",
            )
            .unwrap();
        assert!(p.ends_with("0004_example.com_443_GET_"));
        let ip = "127.0.0.1".parse().unwrap();
        let p = rec
            .begin(ip, "example.com", 443, "GET", "/a/b.json?x=1&y=2")
            .unwrap();
        assert!(p.ends_with("0005_example.com_443_GET_a-b-json"));
        fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn suffix_survives_clamping() {
        let base = Path::new("/x").join("a".repeat(250));
        let p = with_suffix(&base, ".res.body.json.gz");
        let name = p.file_name().unwrap().to_str().unwrap();
        assert_eq!(name.len(), 255);
        assert!(name.ends_with("a.res.body.json.gz"));
    }
}
