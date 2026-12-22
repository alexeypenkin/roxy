//! Minimal HTTP/1.x message framing: head parsing and body relaying.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::recorder::BodySink;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

const MAX_HEAD: usize = 1 << 20;
const MAX_LINE: usize = 64 * 1024;
const MAX_HEADERS: usize = 256;

pub type Headers = Vec<(String, Vec<u8>)>;

#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    pub target: String,
    pub version: u8,
    pub headers: Headers,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub version: u8,
    pub code: u16,
    pub headers: Headers,
    /// Exact bytes of the status line + headers as received.
    pub raw: Vec<u8>,
}

pub fn header<'a>(h: &'a Headers, name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
        .map(str::trim)
}

/// True if any `name` header contains `token` in its comma-separated list.
pub fn has_token(h: &Headers, name: &str, token: &str) -> bool {
    h.iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case(name))
        .any(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token))
        })
}

fn own_headers(h: &[httparse::Header]) -> Headers {
    h.iter()
        .map(|h| (h.name.to_string(), h.value.to_vec()))
        .collect()
}

fn bad_data<E: ToString>(e: E) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

fn unexpected_eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "connection closed in the middle of a message",
    )
}

/// A connection with a read buffer.
pub struct Conn {
    pub io: BoxIo,
    pub buf: BytesMut,
}

impl Conn {
    pub fn new(io: BoxIo) -> Self {
        Self {
            io,
            buf: BytesMut::with_capacity(16 * 1024),
        }
    }

    pub async fn fill(&mut self) -> io::Result<usize> {
        if self.buf.capacity() - self.buf.len() < 4096 {
            self.buf.reserve(16 * 1024);
        }
        self.io.read_buf(&mut self.buf).await
    }

    async fn fill_or_eof(&mut self) -> io::Result<()> {
        if self.fill().await? == 0 {
            Err(unexpected_eof())
        } else {
            Ok(())
        }
    }

    /// Reads a request head. `Ok(None)` on clean EOF between requests.
    pub async fn read_request(&mut self) -> io::Result<Option<Request>> {
        loop {
            if !self.buf.is_empty() {
                let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
                let mut req = httparse::Request::new(&mut headers);
                match req.parse(&self.buf).map_err(bad_data)? {
                    httparse::Status::Complete(n) => {
                        let r = Request {
                            method: req.method.unwrap_or_default().to_string(),
                            target: req.path.unwrap_or_default().to_string(),
                            version: req.version.unwrap_or(1),
                            headers: own_headers(req.headers),
                        };
                        self.buf.advance(n);
                        return Ok(Some(r));
                    }
                    httparse::Status::Partial if self.buf.len() > MAX_HEAD => {
                        return Err(bad_data("request head too large"));
                    }
                    httparse::Status::Partial => {}
                }
            }
            if self.fill().await? == 0 {
                return if self.buf.iter().all(u8::is_ascii_whitespace) {
                    Ok(None)
                } else {
                    Err(unexpected_eof())
                };
            }
        }
    }

    /// Reads a response head. `Ok(None)` if the peer closed before sending anything.
    pub async fn read_response(&mut self) -> io::Result<Option<Response>> {
        loop {
            if !self.buf.is_empty() {
                let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
                let mut res = httparse::Response::new(&mut headers);
                match res.parse(&self.buf).map_err(bad_data)? {
                    httparse::Status::Complete(n) => {
                        let version = res.version.unwrap_or(1);
                        let code = res.code.unwrap_or(0);
                        let headers = own_headers(res.headers);
                        let raw = self.buf.split_to(n).to_vec();
                        return Ok(Some(Response {
                            version,
                            code,
                            headers,
                            raw,
                        }));
                    }
                    httparse::Status::Partial if self.buf.len() > MAX_HEAD => {
                        return Err(bad_data("response head too large"));
                    }
                    httparse::Status::Partial => {}
                }
            }
            if self.fill().await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(unexpected_eof())
                };
            }
        }
    }

    /// Reads one line including its terminating LF.
    async fn read_line(&mut self) -> io::Result<BytesMut> {
        let mut scanned = 0;
        loop {
            if let Some(pos) = self.buf[scanned..].iter().position(|&b| b == b'\n') {
                return Ok(self.buf.split_to(scanned + pos + 1));
            }
            scanned = self.buf.len();
            if scanned > MAX_LINE {
                return Err(bad_data("line too long"));
            }
            self.fill_or_eof().await?;
        }
    }

    /// Moves exactly `n` bytes from this connection to `dst` and `sink`.
    async fn copy_exact<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        dst: &mut W,
        mut n: u64,
        sink: &mut BodySink,
    ) -> io::Result<()> {
        while n > 0 {
            if self.buf.is_empty() {
                self.fill_or_eof().await?;
            }
            let take = (self.buf.len() as u64).min(n) as usize;
            let chunk = self.buf.split_to(take);
            dst.write_all(&chunk).await?;
            sink.write(&chunk).await;
            n -= take as u64;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    Empty,
    Length(u64),
    Chunked,
    UntilClose,
}

fn length_or_chunked(h: &Headers) -> io::Result<Option<BodyKind>> {
    if h.iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("transfer-encoding"))
    {
        return if has_token(h, "transfer-encoding", "chunked") {
            Ok(Some(BodyKind::Chunked))
        } else {
            Ok(None)
        };
    }
    if let Some(cl) = header(h, "content-length") {
        // Tolerate "N, N" duplicates.
        let first = cl.split(',').next().unwrap_or("").trim();
        let n: u64 = first
            .parse()
            .map_err(|_| bad_data(format!("bad Content-Length {cl:?}")))?;
        return Ok(Some(if n == 0 {
            BodyKind::Empty
        } else {
            BodyKind::Length(n)
        }));
    }
    Ok(None)
}

pub fn request_body_kind(req: &Request) -> io::Result<BodyKind> {
    Ok(length_or_chunked(&req.headers)?.unwrap_or(BodyKind::Empty))
}

pub fn response_body_kind(method: &str, res: &Response) -> io::Result<BodyKind> {
    if method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&res.code)
        || res.code == 204
        || res.code == 304
    {
        return Ok(BodyKind::Empty);
    }
    Ok(length_or_chunked(&res.headers)?.unwrap_or(BodyKind::UntilClose))
}

/// Relays a message body from `src` to `dst` unchanged (chunk framing included),
/// writing the de-chunked payload into `sink`. Returns payload length.
pub async fn relay_body<W: AsyncWrite + Unpin + ?Sized>(
    src: &mut Conn,
    dst: &mut W,
    kind: BodyKind,
    sink: &mut BodySink,
) -> io::Result<u64> {
    let mut total = 0u64;
    match kind {
        BodyKind::Empty => {}
        BodyKind::Length(n) => {
            src.copy_exact(dst, n, sink).await?;
            total = n;
        }
        BodyKind::UntilClose => loop {
            if src.buf.is_empty() && src.fill().await? == 0 {
                break;
            }
            let chunk = src.buf.split();
            dst.write_all(&chunk).await?;
            sink.write(&chunk).await;
            total += chunk.len() as u64;
        },
        BodyKind::Chunked => loop {
            let line = src.read_line().await?;
            dst.write_all(&line).await?;
            let text = String::from_utf8_lossy(&line);
            let size_str = text.split(';').next().unwrap_or("").trim();
            let size = u64::from_str_radix(size_str, 16)
                .map_err(|_| bad_data(format!("bad chunk size {size_str:?}")))?;
            if size == 0 {
                // Trailers, terminated by an empty line.
                loop {
                    let l = src.read_line().await?;
                    dst.write_all(&l).await?;
                    if l.as_ref() == b"\r\n" || l.as_ref() == b"\n" {
                        break;
                    }
                }
                break;
            }
            src.copy_exact(dst, size, sink).await?;
            total += size;
            let crlf = src.read_line().await?;
            dst.write_all(&crlf).await?;
        },
    }
    dst.flush().await?;
    Ok(total)
}

/// A stream that first yields already-buffered bytes, then reads from `inner`.
pub struct Prefixed {
    prefix: Bytes,
    inner: BoxIo,
}

impl Prefixed {
    pub fn new(prefix: Bytes, inner: BoxIo) -> Self {
        Self { prefix, inner }
    }
}

impl AsyncRead for Prefixed {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(n);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Prefixed {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
