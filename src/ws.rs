//! WebSocket relaying with frame decoding for the logs.
//!
//! Bytes are forwarded unchanged; a copy is parsed into frames/messages and
//! appended to `<base>.req.body.txt` (client -> server) and `<base>.res.body.txt`
//! (server -> client).

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use bytes::BytesMut;
use chrono::Local;
use flate2::{Decompress, FlushDecompress, Status};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::http::Conn;

const MAX_MESSAGE: usize = 64 << 20;

/// Relays an upgraded connection until either side closes.
/// When `log` is `Some((req_path, res_path, deflate))`, WebSocket frames are logged.
pub async fn relay(client: &mut Conn, upstream: &mut Conn, log: Option<(PathBuf, PathBuf, bool)>) {
    let (c_log, s_log) = match log {
        Some((req, res, deflate)) => (
            Some(FrameLog::new(req, deflate)),
            Some(FrameLog::new(res, deflate)),
        ),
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

async fn pump<R, W>(r: &mut R, w: &mut W, leftover: BytesMut, mut log: Option<FrameLog>)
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

struct FrameLog {
    path: PathBuf,
    file: Option<File>,
    disabled: bool,
    deflate: bool,
    inflater: Option<Decompress>,
    buf: Vec<u8>,
    msg: Vec<u8>,
    msg_opcode: u8,
    msg_compressed: bool,
}

impl FrameLog {
    fn new(path: PathBuf, deflate: bool) -> Self {
        Self {
            path,
            file: None,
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
            self.note(&format!(
                "frame of {len} bytes is too large, frame logging stopped"
            ));
            self.disabled = true;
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
            self.entry(opcode, &payload, false);
            return;
        }
        if opcode != 0 {
            self.msg = payload;
            self.msg_opcode = opcode;
            self.msg_compressed = rsv1 && self.deflate;
        } else {
            if self.msg.len() + payload.len() > MAX_MESSAGE {
                self.note("message too large, frame logging stopped");
                self.disabled = true;
                return;
            }
            self.msg.extend_from_slice(&payload);
        }
        if fin {
            let msg = std::mem::take(&mut self.msg);
            if self.msg_compressed {
                match self.inflate(&msg) {
                    Some(plain) => self.entry(self.msg_opcode, &plain, true),
                    None => {
                        self.note("permessage-deflate decoding failed; raw payload follows");
                        self.entry(self.msg_opcode, &msg, false);
                    }
                }
            } else {
                self.entry(self.msg_opcode, &msg, false);
            }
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

    fn entry(&mut self, opcode: u8, payload: &[u8], inflated: bool) {
        let kind = match opcode {
            1 => "TEXT",
            2 => "BINARY",
            8 => "CLOSE",
            9 => "PING",
            10 => "PONG",
            _ => "OPCODE",
        };
        let mut s = format!(
            "--- {} {kind}{} {} bytes{} ---\n",
            Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
            if kind == "OPCODE" {
                format!("({opcode})")
            } else {
                String::new()
            },
            payload.len(),
            if inflated { " (inflated)" } else { "" },
        );
        let mut body: Vec<u8> = Vec::new();
        match opcode {
            1 => body.extend_from_slice(payload),
            8 if payload.len() >= 2 => {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                body.extend_from_slice(
                    format!(
                        "code={code} reason={}",
                        String::from_utf8_lossy(&payload[2..])
                    )
                    .as_bytes(),
                );
            }
            8..=10 if payload.iter().all(|b| !b.is_ascii_control()) => {
                body.extend_from_slice(payload)
            }
            _ => body.extend_from_slice(hexdump(payload).as_bytes()),
        }
        if !body.is_empty() && !body.ends_with(b"\n") {
            body.push(b'\n');
        }
        body.push(b'\n');
        let mut out = std::mem::take(&mut s).into_bytes();
        out.extend_from_slice(&body);
        self.write(&out);
    }

    fn note(&mut self, msg: &str) {
        self.write(format!("--- roxy: {msg} ---\n\n").as_bytes());
    }

    fn write(&mut self, data: &[u8]) {
        if self.file.is_none() {
            match File::create(&self.path) {
                Ok(f) => self.file = Some(f),
                Err(e) => {
                    eprintln!("roxy: cannot write {}: {e}", self.path.display());
                    self.disabled = true;
                    return;
                }
            }
        }
        if let Err(e) = self.file.as_mut().unwrap().write_all(data) {
            eprintln!("roxy: cannot write {}: {e}", self.path.display());
            self.disabled = true;
        }
    }
}

fn hexdump(data: &[u8]) -> String {
    let mut s = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        s.push_str(&format!("{:08x}  ", i * 16));
        for j in 0..16 {
            match chunk.get(j) {
                Some(b) => s.push_str(&format!("{b:02x} ")),
                None => s.push_str("   "),
            }
            if j == 7 {
                s.push(' ');
            }
        }
        s.push_str(" |");
        s.extend(chunk.iter().map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        }));
        s.push_str("|\n");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_masked_fragmented_and_deflated_frames() {
        let dir = std::env::temp_dir().join(format!("roxy-ws-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x.req.body");
        let mut log = FrameLog::new(path.clone(), true);

        // Masked text "Hello" (RFC 6455 example), split across feeds.
        let frame = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        log.feed(&frame[..3]);
        log.feed(&frame[3..]);
        // Fragmented unmasked "Hel" + "lo".
        log.feed(&[0x01, 0x03, b'H', b'e', b'l', 0x80, 0x02, b'l', b'o']);
        // permessage-deflate "Hello" (RFC 7692 example).
        log.feed(&[0xc1, 0x07, 0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00]);
        // Ping.
        log.feed(&[0x89, 0x02, b'h', b'i']);
        drop(log);

        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.matches("\nHello\n").count(), 3, "{text}");
        assert!(text.contains("(inflated)"));
        assert!(text.contains("PING 2 bytes"));
        std::fs::remove_dir_all(dir).ok();
    }
}
