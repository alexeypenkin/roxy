//! WebSocket relaying with per-message recording.
//!
//! Bytes are forwarded unchanged; a copy is parsed into frames and every
//! complete data message is written to its own file, numbered with one
//! counter shared by both directions:
//! `<base>.req.body.001.json` (client -> server),
//! `<base>.res.101.body.002.pb` (server -> client), ...
//! Control frames (ping, pong, close) are not recorded.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use flate2::{Decompress, FlushDecompress, Status};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::http::Conn;
use crate::recorder::with_suffix;
use crate::sniff;

const MAX_MESSAGE: usize = 64 << 20;
/// Messages recorded per connection (both directions together).
const MAX_MESSAGES: usize = 999;

/// What to record for a WebSocket connection.
pub struct WsLog {
    pub base: PathBuf,
    /// File name part for client -> server messages, e.g. `.req.body`.
    pub req_kind: String,
    /// File name part for server -> client messages, e.g. `.res.101.body`.
    pub res_kind: String,
    /// permessage-deflate was negotiated.
    pub deflate: bool,
}

/// Relays an upgraded connection until either side closes.
/// With `log`, WebSocket messages are recorded.
pub async fn relay(client: &mut Conn, upstream: &mut Conn, log: Option<WsLog>) {
    let (c_log, s_log) = match log {
        Some(l) => {
            let counter = Arc::new(AtomicUsize::new(0));
            (
                Some(Recorder::new(
                    &l.base,
                    &l.req_kind,
                    l.deflate,
                    counter.clone(),
                )),
                Some(Recorder::new(&l.base, &l.res_kind, l.deflate, counter)),
            )
        }
        None => (None, None),
    };
    let c_left = client.buf.split();
    let s_left = upstream.buf.split();
    let (mut cr, mut cw) = tokio::io::split(&mut client.io);
    let (mut sr, mut sw) = tokio::io::split(&mut upstream.io);

    let c2s = pump(&mut cr, &mut sw, c_left, c_log);
    let s2c = pump(&mut sr, &mut cw, s_left, s_log);
    tokio::pin!(c2s, s2c);
    // When one direction finishes, give the other a moment to deliver the rest.
    tokio::select! {
        _ = &mut c2s => { let _ = tokio::time::timeout(Duration::from_secs(5), s2c).await; }
        _ = &mut s2c => { let _ = tokio::time::timeout(Duration::from_secs(5), c2s).await; }
    }
}

async fn pump<R, W>(r: &mut R, w: &mut W, leftover: BytesMut, mut log: Option<Recorder>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if !leftover.is_empty() {
        if w.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = w.flush().await;
        if let Some(l) = log.as_mut() {
            l.feed(&leftover);
        }
    }
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if w.write_all(&buf[..n]).await.is_err() || w.flush().await.is_err() {
            break;
        }
        if let Some(l) = log.as_mut() {
            l.feed(&buf[..n]);
        }
    }
    let _ = w.shutdown().await;
}

/// Parses one direction of a WebSocket stream and writes each message.
struct Recorder {
    base: PathBuf,
    kind: String,
    counter: Arc<AtomicUsize>,
    disabled: bool,
    deflate: bool,
    inflater: Option<Decompress>,
    buf: Vec<u8>,
    msg: Vec<u8>,
    msg_opcode: u8,
    msg_compressed: bool,
}

impl Recorder {
    fn new(base: &Path, kind: &str, deflate: bool, counter: Arc<AtomicUsize>) -> Self {
        Self {
            base: base.to_path_buf(),
            kind: kind.to_string(),
            counter,
            disabled: false,
            deflate,
            inflater: None,
            buf: Vec::new(),
            msg: Vec::new(),
            msg_opcode: 0,
            msg_compressed: false,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        if self.disabled {
            return;
        }
        self.buf.extend_from_slice(data);
        while let Some(consumed) = self.parse_one() {
            self.buf.drain(..consumed);
            if self.disabled {
                self.buf = Vec::new();
                return;
            }
        }
    }

    /// Parses and handles one complete frame at the start of `buf`.
    fn parse_one(&mut self) -> Option<usize> {
        let b = &self.buf;
        if b.len() < 2 {
            return None;
        }
        let fin = b[0] & 0x80 != 0;
        let rsv1 = b[0] & 0x40 != 0;
        let opcode = b[0] & 0x0f;
        let masked = b[1] & 0x80 != 0;
        let mut off = 2;
        let len = match b[1] & 0x7f {
            126 => {
                if b.len() < 4 {
                    return None;
                }
                off = 4;
                u16::from_be_bytes([b[2], b[3]]) as u64
            }
            127 => {
                if b.len() < 10 {
                    return None;
                }
                off = 10;
                u64::from_be_bytes(b[2..10].try_into().unwrap())
            }
            n => n as u64,
        };
        if len > MAX_MESSAGE as u64 {
            self.stop(&format!("a {len}-byte frame is too large"));
            return Some(0);
        }
        let mask = if masked {
            if b.len() < off + 4 {
                return None;
            }
            let m = [b[off], b[off + 1], b[off + 2], b[off + 3]];
            off += 4;
            Some(m)
        } else {
            None
        };
        let end = off + len as usize;
        if b.len() < end {
            return None;
        }
        let mut payload = b[off..end].to_vec();
        if let Some(m) = mask {
            payload
                .iter_mut()
                .enumerate()
                .for_each(|(i, x)| *x ^= m[i % 4]);
        }
        self.frame(fin, rsv1, opcode, payload);
        Some(end)
    }

    fn frame(&mut self, fin: bool, rsv1: bool, opcode: u8, payload: Vec<u8>) {
        if opcode >= 8 {
            return; // control frame: not recorded
        }
        if opcode != 0 {
            self.msg = payload;
            self.msg_opcode = opcode;
            self.msg_compressed = rsv1 && self.deflate;
        } else {
            if self.msg.len() + payload.len() > MAX_MESSAGE {
                self.stop("a message is too large");
                return;
            }
            self.msg.extend_from_slice(&payload);
        }
        if fin {
            let msg = std::mem::take(&mut self.msg);
            let data = if self.msg_compressed {
                // If inflating fails, record the raw payload.
                self.inflate(&msg).unwrap_or(msg)
            } else {
                msg
            };
            self.write(self.msg_opcode, &data);
        }
    }

    fn inflate(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let inf = self.inflater.get_or_insert_with(|| Decompress::new(false));
        let mut input = data.to_vec();
        input.extend_from_slice(&[0x00, 0x00, 0xff, 0xff]);
        let mut out = Vec::with_capacity(input.len() * 4);
        let mut pos = 0;
        loop {
            if out.capacity() - out.len() < 16 * 1024 {
                out.reserve(64 * 1024);
            }
            let (in0, out0) = (inf.total_in(), out.len());
            let status = inf
                .decompress_vec(&input[pos..], &mut out, FlushDecompress::Sync)
                .ok()?;
            pos += (inf.total_in() - in0) as usize;
            if status == Status::StreamEnd || out.len() > MAX_MESSAGE {
                break;
            }
            let full = out.len() == out.capacity();
            if pos >= input.len() && !full {
                break;
            }
            if inf.total_in() == in0 && out.len() == out0 && !full {
                break; // no progress
            }
        }
        Some(out)
    }

    fn write(&mut self, opcode: u8, data: &[u8]) {
        let n = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
        if n > MAX_MESSAGES {
            if n == MAX_MESSAGES + 1 {
                eprintln!(
                    "roxy: {}: more than {MAX_MESSAGES} WebSocket messages, not recording the rest",
                    self.base.display()
                );
            }
            self.disabled = true;
            return;
        }
        let ext = if opcode == 1 {
            sniff::text(data, true).unwrap_or("txt")
        } else {
            sniff::sniff(data, true).unwrap_or("bin")
        };
        let path = with_suffix(&self.base, &format!("{}.{n:03}.{ext}", self.kind));
        if let Err(e) = std::fs::write(&path, data) {
            eprintln!("roxy: cannot write {}: {e}", path.display());
        }
    }

    fn stop(&mut self, why: &str) {
        eprintln!(
            "roxy: {}: {why}, not recording further WebSocket messages",
            self.base.display()
        );
        self.disabled = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_each_message_with_shared_numbering() {
        let dir = std::env::temp_dir().join(format!("roxy-ws-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = dir.join("x");
        let counter = Arc::new(AtomicUsize::new(0));
        let mut c2s = Recorder::new(&base, ".req.body", true, counter.clone());
        let mut s2c = Recorder::new(&base, ".res.101.body", true, counter);

        // Masked text "Hello" (RFC 6455 example), split across feeds.
        let frame = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        c2s.feed(&frame[..3]);
        c2s.feed(&frame[3..]);
        // Server: fragmented JSON text {"a":1}, with a ping in between.
        s2c.feed(&[0x01, 0x03, b'{', b'"', b'a']);
        s2c.feed(&[0x89, 0x02, b'h', b'i']);
        s2c.feed(&[0x80, 0x04, b'"', b':', b'1', b'}']);
        // Client: permessage-deflate "Hello" (RFC 7692 example).
        c2s.feed(&[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]);
        // Server: binary protobuf (field 1 = 150, field 2 = "testing").
        let mut pb = vec![0x82, 0x0c, 0x08, 0x96, 0x01, 0x12, 0x07];
        pb.extend_from_slice(b"testing");
        s2c.feed(&pb);
        // Server: unrecognisable binary.
        s2c.feed(&[0x82, 0x03, 0x00, 0xff, 0xfe]);

        let read = |n: &str| std::fs::read(dir.join(n)).unwrap();
        assert_eq!(read("x.req.body.001.txt"), b"Hello");
        assert_eq!(read("x.res.101.body.002.json"), b"{\"a\":1}");
        assert_eq!(read("x.req.body.003.txt"), b"Hello");
        assert_eq!(read("x.res.101.body.004.pb"), &pb[2..]);
        assert_eq!(read("x.res.101.body.005.bin"), b"\x00\xff\xfe");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 5);
        std::fs::remove_dir_all(dir).ok();
    }
}
