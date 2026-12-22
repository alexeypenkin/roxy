//! Traffic recording: per-exchange files and the Apache-style access log.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Local};
use tokio::io::AsyncWriteExt;

/// Most filesystems cap a file name at 255 bytes.
const MAX_FILE_NAME: usize = 255;
const LONGEST_SUFFIX: &str = ".req.head";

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
        let access =
            OpenOptions::new().create(true).append(true).open(log_dir.join("access.log"))?;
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
    pub fn begin(&self, ip: IpAddr, host: &str, port: u16, path: &str) -> io::Result<PathBuf> {
        let dir = self.log_dir.join(ip_dir(ip)).join(&self.session);
        fs::create_dir_all(&dir)?;
        let seq = {
            let mut c = self.counters.lock().unwrap();
            let e = c.entry(ip).or_insert(0);
            *e += 1;
            *e
        };
        let prefix = format!("{seq:04}_{}_{port}_", escape(host, usize::MAX));
        let budget = MAX_FILE_NAME.saturating_sub(prefix.len() + LONGEST_SUFFIX.len());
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

/// Replaces every character outside `[A-Za-z0-9._]` with '-' and truncates.
pub fn escape(s: &str, max: usize) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '_' { c } else { '-' })
        .take(max)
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

pub fn with_suffix(base: &Path, suffix: &str) -> PathBuf {
    let mut s = base.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Lazily-created file that receives a message body.
pub struct BodySink {
    path: PathBuf,
    file: Option<tokio::io::BufWriter<tokio::fs::File>>,
    failed: bool,
}

impl BodySink {
    pub fn new(path: PathBuf) -> Self {
        Self { path, file: None, failed: false }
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

    /// Flushes; returns the path if anything was written.
    pub async fn finish(&mut self) -> Option<PathBuf> {
        let mut f = self.file.take()?;
        if let Err(e) = f.flush().await {
            self.fail(e);
            return None;
        }
        Some(self.path.clone())
    }
}

/// Decodes a body file in place according to `Content-Encoding`.
/// Leaves the file untouched if any encoding is unknown or decoding fails.
pub fn decode_file(path: &Path, content_encoding: &str) {
    let encs: Vec<String> = content_encoding
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty() && e != "identity")
        .collect();
    if encs.is_empty() {
        return;
    }
    let Ok(mut data) = fs::read(path) else { return };
    for enc in encs.iter().rev() {
        match decode(enc, &data) {
            Some(d) => data = d,
            None => return,
        }
    }
    // Write-then-rename so readers never see a half-decoded file.
    let tmp = with_suffix(path, ".decoding");
    if let Err(e) = fs::write(&tmp, data).and_then(|_| fs::rename(&tmp, path)) {
        eprintln!("roxy: cannot write {}: {e}", path.display());
        let _ = fs::remove_file(&tmp);
    }
}

fn decode(enc: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match enc {
        "gzip" | "x-gzip" => flate2::read::MultiGzDecoder::new(data).read_to_end(&mut out).ok()?,
        "deflate" => match flate2::read::ZlibDecoder::new(data).read_to_end(&mut out) {
            Ok(n) => n,
            Err(_) => {
                out.clear();
                flate2::read::DeflateDecoder::new(data).read_to_end(&mut out).ok()?
            }
        },
        "br" => brotli::Decompressor::new(data, 4096).read_to_end(&mut out).ok()?,
        _ => return None,
    };
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_truncates() {
        assert_eq!(escape("/api/v1/users?id=5&x=a b", 200), "-api-v1-users-id-5-x-a-b");
        assert_eq!(escape(&"/a".repeat(300), 200).len(), 200);
    }

    #[test]
    fn file_name_fits_filesystem_limit() {
        let dir = std::env::temp_dir().join(format!("roxy-test-{}", std::process::id()));
        let rec = Recorder::new(&dir, "s".into(), 200, true).unwrap();
        let host = "h".repeat(120);
        let p = rec.begin("127.0.0.1".parse().unwrap(), &host, 443, &"/x".repeat(300)).unwrap();
        let name = with_suffix(&p, ".req.head");
        assert!(name.file_name().unwrap().len() <= 255);
        let p = rec.begin("127.0.0.1".parse().unwrap(), "example.com", 443, "/").unwrap();
        assert!(p.ends_with("0002_example.com_443_-"));
        fs::remove_dir_all(dir).ok();
    }
}
