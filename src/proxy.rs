//! Connection handling: plain HTTP proxying, CONNECT tunnels with TLS
//! interception, WebSocket upgrades.

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use chrono::Local;
use rustls::ServerConfig;
use rustls::pki_types::ServerName;
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::ca::CertAuthority;
use crate::http::{
    self, BodyKind, BoxIo, Conn, Prefixed, Request, Response, has_token, header, relay_body,
};
use crate::recorder::{BodyOptions, BodySink, Recorder, with_suffix};
use crate::upstream::{self, Proxies};
use crate::ws;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

pub struct Ctx {
    pub provider: Arc<rustls::crypto::CryptoProvider>,
    pub ca: CertAuthority,
    pub rec: Recorder,
    pub tls: TlsConnector,
    pub body_options: BodyOptions,
    pub proxies: Proxies,
    pub verbose: bool,
}

/// Where requests are sent upstream.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    tls: bool,
    host: String,
    port: u16,
    /// Name used for upstream SNI / certificate verification.
    sni: String,
}

impl Target {
    fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.tls { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

pub async fn handle_client(stream: TcpStream, peer: SocketAddr, ctx: Arc<Ctx>) -> Result<()> {
    let _ = stream.set_nodelay(true);
    serve_http(Conn::new(Box::new(stream)), peer, ctx, None).await
}

/// Serves HTTP/1.x requests on `client`. Inside a CONNECT tunnel `tunnel`
/// fixes the upstream; otherwise requests must use absolute-form URLs.
async fn serve_http(
    mut client: Conn,
    peer: SocketAddr,
    ctx: Arc<Ctx>,
    tunnel: Option<Target>,
) -> Result<()> {
    let mut upstream: Option<(Route, Conn)> = None;
    loop {
        let req = match client.read_request().await {
            Ok(Some(r)) => r,
            Ok(None) => return Ok(()),
            Err(e) => {
                if e.kind() == std::io::ErrorKind::InvalidData {
                    let _ =
                        respond(&mut client.io, 400, "Bad Request", &format!("roxy: {e}\n")).await;
                }
                return Err(e.into());
            }
        };

        if req.method.eq_ignore_ascii_case("CONNECT") {
            if tunnel.is_some() {
                respond(&mut client.io, 400, "Bad Request", "roxy: nested CONNECT\n").await?;
                return Ok(());
            }
            return Box::pin(handle_connect(client, req, peer, ctx)).await;
        }

        let (target, path) = match &tunnel {
            Some(t) => (t.clone(), req.target.clone()),
            None => match parse_absolute(&req.target) {
                Some(x) => x,
                None => return serve_local(&mut client, &req, &ctx).await,
            },
        };

        if !exchange(&mut client, &mut upstream, &req, target, path, peer, &ctx).await? {
            return Ok(());
        }
    }
}

/// Requests addressed to roxy itself (origin-form, outside a tunnel).
async fn serve_local(client: &mut Conn, req: &Request, ctx: &Ctx) -> Result<()> {
    let path = req.target.split('?').next().unwrap_or("");
    let (ctype, body): (&str, Vec<u8>) = match path {
        "/roxy-ca.crt" | "/ca.crt" | "/ca.pem" => ("application/x-pem-file", ctx.ca.cert_pem()?),
        "/roxy-ca.cer" | "/ca.cer" | "/ca.der" => {
            ("application/x-x509-ca-cert", ctx.ca.cert_der().to_vec())
        }
        _ => {
            let msg = "This is roxy, a logging HTTP(S)/WS(S) proxy.\n\
                       Configure it as your HTTP/HTTPS proxy instead of browsing to it.\n\
                       CA certificate: /roxy-ca.crt (PEM) or /roxy-ca.cer (DER)\n";
            respond(&mut client.io, 400, "Bad Request", msg).await?;
            return Ok(());
        }
    };
    let mut head = Vec::new();
    write!(
        head,
        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Disposition: attachment; filename=\"roxy-ca{}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        if ctype.contains("pem") {
            ".crt"
        } else {
            ".cer"
        },
        body.len()
    )?;
    client.io.write_all(&head).await?;
    client.io.write_all(&body).await?;
    client.io.flush().await?;
    Ok(())
}

async fn handle_connect(
    mut client: Conn,
    req: Request,
    peer: SocketAddr,
    ctx: Arc<Ctx>,
) -> Result<()> {
    let Some((host, port)) = parse_authority(&req.target, 443) else {
        respond(
            &mut client.io,
            400,
            "Bad Request",
            "roxy: bad CONNECT target\n",
        )
        .await?;
        return Ok(());
    };
    client
        .io
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client.io.flush().await?;

    if client.buf.is_empty() && client.fill().await? == 0 {
        return Ok(());
    }

    if client.buf[0] == 0x16 {
        // TLS ClientHello: intercept.
        let prefix = client.buf.split().freeze();
        let stream = Prefixed::new(prefix, client.io);
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let sni = start.client_hello().server_name().map(str::to_string);
        let cert_host = sni.clone().unwrap_or_else(|| host.clone());
        let ck = ctx.ca.leaf(&cert_host)?;
        let mut config = ServerConfig::builder_with_provider(ctx.provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(ck)));
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = match start.into_stream(Arc::new(config)).await {
            Ok(t) => t,
            Err(e) => {
                eprintln!(
                    "roxy: TLS handshake with client {} for {cert_host} failed: {e} \
                     (is the roxy CA trusted by the client?)",
                    peer.ip().to_canonical()
                );
                return Ok(());
            }
        };
        // If the client CONNECTed to an IP but sent SNI, verify upstream against the SNI.
        let upstream_name = match (&sni, host.parse::<std::net::IpAddr>()) {
            (Some(s), Ok(_)) => s.clone(),
            _ => host.clone(),
        };
        let target = Target {
            tls: true,
            host,
            port,
            sni: upstream_name,
        };
        serve_http(Conn::new(Box::new(tls)), peer, ctx, Some(target)).await
    } else if looks_like_http(&client.buf) {
        let target = Target {
            tls: false,
            sni: host.clone(),
            host,
            port,
        };
        serve_http(client, peer, ctx, Some(target)).await
    } else {
        // Unknown protocol: blind tunnel (not recorded beyond access.log).
        let started = Local::now();
        let up = match open_stream(&ctx, true, &host, port, false).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("roxy: cannot connect to {host}:{port}: {e:#}");
                return Ok(());
            }
        };
        let (mut up_io, leftover) = (up.io, up.buf);
        up_io.write_all(&client.buf).await?;
        client.io.write_all(&leftover).await?;
        let (a, b) = tokio::io::copy_bidirectional(&mut client.io, &mut up_io)
            .await
            .unwrap_or((0, 0));
        ctx.rec.access(
            peer.ip(),
            started,
            &format!("CONNECT {}:{port} HTTP/1.{}", host, req.version),
            200,
            Some(a + b + client.buf.len() as u64),
            None,
            None,
        );
        Ok(())
    }
}

/// An upstream connection's target, and whether it goes to an HTTP proxy
/// that gets absolute-form requests (instead of straight to the target).
type Route = (Target, bool);

fn looks_like_http(buf: &[u8]) -> bool {
    let word: Vec<u8> = buf
        .iter()
        .take(16)
        .take_while(|&&b| b != b' ')
        .copied()
        .collect();
    !word.is_empty() && word.iter().all(u8::is_ascii_uppercase)
}

/// Performs one request/response exchange. Returns whether the client
/// connection can be kept alive.
async fn exchange(
    client: &mut Conn,
    upstream: &mut Option<(Route, Conn)>,
    req: &Request,
    target: Target,
    path: String,
    peer: SocketAddr,
    ctx: &Ctx,
) -> Result<bool> {
    let started = Local::now();
    let ip = peer.ip();
    let base = ctx
        .rec
        .begin(ip, &target.host, target.port, &req.method, &path)?;

    let host_hdr = header(&req.headers, "host").map(str::to_string);
    let url = format!(
        "{}://{}{}",
        target.scheme(),
        host_hdr.clone().unwrap_or_else(|| target.authority()),
        path
    );
    let request_line = format!("{} {} HTTP/1.{}", req.method, url, req.version);
    let referer = header(&req.headers, "referer").map(str::to_string);
    let ua = header(&req.headers, "user-agent").map(str::to_string);
    let log = |status: u16, bytes: Option<u64>| {
        ctx.rec.access(
            ip,
            started,
            &request_line,
            status,
            bytes,
            referer.as_deref(),
            ua.as_deref(),
        )
    };

    // Rebuild the head in origin-form, without proxy-only headers.
    let expect_continue =
        header(&req.headers, "expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));
    let mut fields = Vec::new();
    if host_hdr.is_none() {
        write!(fields, "Host: {}\r\n", target.authority())?;
    }
    for (name, value) in &req.headers {
        let n = name.to_ascii_lowercase();
        if n == "proxy-connection"
            || n == "proxy-authorization"
            || (n == "expect" && expect_continue)
        {
            continue;
        }
        fields.extend_from_slice(name.as_bytes());
        fields.extend_from_slice(b": ");
        fields.extend_from_slice(value);
        fields.extend_from_slice(b"\r\n");
    }
    fields.extend_from_slice(b"\r\n");
    let mut head = format!("{} {} HTTP/1.{}\r\n", req.method, path, req.version).into_bytes();
    head.extend_from_slice(&fields);
    // The recorded head is what the origin server gets, also when the
    // request goes through an upstream proxy.
    write_file(&with_suffix(&base, ".req.head"), &head).await;

    // Plain HTTP through an HTTP(S) proxy: absolute-form request to the
    // proxy. Upgrades (WebSocket) go through a CONNECT tunnel instead.
    let forward = if target.tls || header(&req.headers, "upgrade").is_some() {
        None
    } else {
        ctx.proxies
            .select(false, &target.host)
            .filter(|p| p.is_http())
    };
    if let Some(p) = forward {
        let mut wire = format!(
            "{} http://{}{} HTTP/1.{}\r\n",
            req.method,
            target.authority(),
            path,
            req.version
        );
        if let Some(auth) = p.authorization() {
            wire.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        head = wire.into_bytes();
        head.extend_from_slice(&fields);
    }
    let route: Route = (target.clone(), forward.is_some());

    let req_kind = http::request_body_kind(req)?;
    if expect_continue && req_kind != BodyKind::Empty {
        client
            .io
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        client.io.flush().await?;
    }

    let mut req_sink = BodySink::new(&base, ".req.body", header(&req.headers, "content-type"));
    let mut res_head_log = Vec::new();
    let mut last_code = 0u16;
    let mut retried = false;

    let res: Response = loop {
        if upstream.as_ref().is_some_and(|(r, _)| *r != route) {
            *upstream = None;
        }
        let fresh = upstream.is_none();
        if fresh {
            match connect_upstream(ctx, &target, route.1).await {
                Ok(c) => *upstream = Some((route.clone(), c)),
                Err(e) => {
                    let msg = format!(
                        "roxy: cannot connect to {}:{}: {e:#}\n",
                        target.host, target.port
                    );
                    return fail(client, &base, 502, "Bad Gateway", &msg, &log).await;
                }
            }
        }
        let up = &mut upstream.as_mut().unwrap().1;

        let result: std::io::Result<Option<Response>> = async {
            up.io.write_all(&head).await?;
            relay_body(client, &mut up.io, req_kind, &mut req_sink).await?;
            up.io.flush().await?;
            // Forward interim (1xx) responses, return the final one.
            loop {
                let Some(r) = up.read_response().await? else {
                    return Ok(None);
                };
                res_head_log.extend_from_slice(&r.raw);
                last_code = r.code;
                if (100..200).contains(&r.code) && r.code != 101 {
                    if !(r.code == 100 && expect_continue) {
                        client.io.write_all(&r.raw).await?;
                    }
                    continue;
                }
                return Ok(Some(r));
            }
        }
        .await;

        match result {
            Ok(Some(r)) => break r,
            // A reused keep-alive connection may have been closed by the server: retry once.
            Ok(None) | Err(_)
                if !fresh && !retried && req_kind == BodyKind::Empty && res_head_log.is_empty() =>
            {
                *upstream = None;
                retried = true;
            }
            Ok(None) => {
                *upstream = None;
                let msg = "roxy: upstream closed the connection without a response\n";
                return fail(client, &base, 502, "Bad Gateway", msg, &log).await;
            }
            Err(e) => {
                *upstream = None;
                if !res_head_log.is_empty() {
                    let name = format!(".res.{last_code}.head");
                    write_file(&with_suffix(&base, &name), &res_head_log).await;
                    return Err(e.into());
                }
                let msg = format!("roxy: upstream error: {e}\n");
                return fail(client, &base, 502, "Bad Gateway", &msg, &log).await;
            }
        }
    };

    req_sink
        .finish(header(&req.headers, "content-encoding"), ctx.body_options)
        .await;
    let res_kind_name = format!(".res.{}", res.code);
    write_file(
        &with_suffix(&base, &format!("{res_kind_name}.head")),
        &res_head_log,
    )
    .await;
    client.io.write_all(&res.raw).await?;

    if res.code == 101 {
        client.io.flush().await?;
        log(101, None);
        let (_, mut up) = upstream.take().unwrap();
        let ws_log = has_token(&res.headers, "upgrade", "websocket").then(|| {
            let deflate = header(&res.headers, "sec-websocket-extensions")
                .is_some_and(|v| v.to_ascii_lowercase().contains("permessage-deflate"));
            ws::WsLog {
                base: base.clone(),
                req_kind: ".req.body".to_string(),
                res_kind: format!("{res_kind_name}.body"),
                deflate,
            }
        });
        ws::relay(client, &mut up, ws_log).await;
        return Ok(false);
    }

    let res_kind = http::response_body_kind(&req.method, &res)?;
    let mut res_sink = BodySink::new(
        &base,
        &format!("{res_kind_name}.body"),
        header(&res.headers, "content-type"),
    );
    let up = &mut upstream.as_mut().unwrap().1;
    let relayed = relay_body(up, &mut client.io, res_kind, &mut res_sink).await;
    res_sink
        .finish(header(&res.headers, "content-encoding"), ctx.body_options)
        .await;
    let n = match relayed {
        Ok(n) => n,
        Err(e) => {
            *upstream = None;
            log(res.code, None);
            return Err(e.into());
        }
    };
    log(res.code, Some(n));

    let res_close = has_token(&res.headers, "connection", "close")
        || (res.version == 0 && !has_token(&res.headers, "connection", "keep-alive"))
        || res_kind == BodyKind::UntilClose;
    let client_close = has_token(&req.headers, "connection", "close")
        || (req.version == 0 && !has_token(&req.headers, "connection", "keep-alive"));
    if res_close {
        *upstream = None;
    }
    Ok(!res_close && !client_close)
}

/// Sends an error response generated by roxy, records it, and closes.
async fn fail(
    client: &mut Conn,
    base: &std::path::Path,
    code: u16,
    reason: &str,
    msg: &str,
    log: &impl Fn(u16, Option<u64>),
) -> Result<bool> {
    eprint!("{msg}");
    let body = response_text(code, reason, msg);
    write_file(&with_suffix(base, &format!(".res.{code}.head")), &body).await;
    let _ = client.io.write_all(&body).await;
    let _ = client.io.flush().await;
    log(code, Some(msg.len() as u64));
    Ok(false)
}

fn response_text(code: u16, reason: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

async fn respond(io: &mut BoxIo, code: u16, reason: &str, body: &str) -> std::io::Result<()> {
    io.write_all(&response_text(code, reason, body)).await?;
    io.flush().await
}

async fn write_file(path: &std::path::Path, data: &[u8]) {
    if let Err(e) = tokio::fs::write(path, data).await {
        eprintln!("roxy: cannot write {}: {e}", path.display());
    }
}

/// Opens a byte stream to `host:port`, directly or through the upstream
/// proxy chosen for it (`tls` selects https_proxy over http_proxy). With
/// `forward` the connection ends at the HTTP proxy (absolute-form requests).
async fn open_stream(ctx: &Ctx, tls: bool, host: &str, port: u16, forward: bool) -> Result<Conn> {
    if let Some(p) = ctx.proxies.select(tls, host) {
        return upstream::open(p, &ctx.tls, host, port, !forward).await;
    }
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("connect timed out"))??;
    let _ = tcp.set_nodelay(true);
    Ok(Conn::new(Box::new(tcp)))
}

async fn connect_upstream(ctx: &Ctx, t: &Target, forward: bool) -> Result<Conn> {
    let conn = open_stream(ctx, t.tls, &t.host, t.port, forward).await?;
    if !t.tls {
        return Ok(conn);
    }
    let io: BoxIo = if conn.buf.is_empty() {
        conn.io
    } else {
        Box::new(Prefixed::new(conn.buf.freeze(), conn.io))
    };
    let name = ServerName::try_from(t.sni.clone())?;
    let tls = timeout(CONNECT_TIMEOUT, ctx.tls.connect(name, io))
        .await
        .map_err(|_| anyhow!("TLS handshake timed out"))?
        .map_err(|e| anyhow!("TLS handshake failed: {e} (use --insecure to skip verification)"))?;
    Ok(Conn::new(Box::new(tls)))
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// Parses `host[:port]`, `[v6][:port]`, ignoring userinfo.
fn parse_authority(s: &str, default_port: u16) -> Option<(String, u16)> {
    let s = s.rsplit('@').next()?;
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let port = match &rest[end + 1..] {
            "" => default_port,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        (&rest[..end], port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (s, default_port),
        }
    };
    (!host.is_empty()).then(|| (host.to_ascii_lowercase(), port))
}

/// Parses an absolute-form request target into upstream target and origin-form path.
fn parse_absolute(target: &str) -> Option<(Target, String)> {
    let (scheme, rest) = target.split_once("://")?;
    let tls = match scheme.to_ascii_lowercase().as_str() {
        "http" | "ws" => false,
        "https" | "wss" => true,
        _ => return None,
    };
    let idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, path) = rest.split_at(idx);
    let path = path.split('#').next().unwrap_or("");
    let path = match path {
        "" => "/".to_string(),
        p if p.starts_with('?') => format!("/{p}"),
        p => p.to_string(),
    };
    let (host, port) = parse_authority(auth, if tls { 443 } else { 80 })?;
    Some((
        Target {
            tls,
            sni: host.clone(),
            host,
            port,
        },
        path,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        let (t, p) = parse_absolute("http://Example.com:8080/a/b?c=1#frag").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.tls, p.as_str()),
            ("example.com", 8080, false, "/a/b?c=1")
        );
        let (t, p) = parse_absolute("https://u:p@[::1]?x").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.tls, p.as_str()),
            ("::1", 443, true, "/?x")
        );
        assert_eq!(t.authority(), "[::1]");
        assert!(parse_absolute("/relative").is_none());
        assert_eq!(
            parse_authority("example.com:443", 1),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            parse_authority("example.com", 443),
            Some(("example.com".into(), 443))
        );
        assert_eq!(
            parse_authority("[2001:db8::1]:8443", 443),
            Some(("2001:db8::1".into(), 8443))
        );
    }
}
