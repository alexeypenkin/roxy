//! Outbound (upstream) proxy support: configuration from the environment
//! the way curl reads it, and connecting through HTTP, HTTPS and SOCKS
//! proxies.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::http::{BoxIo, Conn};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyUrl {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    user: Option<String>,
    pass: Option<String>,
}

impl ProxyUrl {
    /// Parses a proxy URL as curl does: `[scheme://][user[:pass]@]host[:port][/]`.
    /// No scheme means `http`; no port means 1080 (443 for `https`).
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let (scheme, rest) = match s.split_once("://") {
            Some((sc, rest)) => {
                let scheme = match sc.to_ascii_lowercase().as_str() {
                    "http" => Scheme::Http,
                    "https" => Scheme::Https,
                    "socks4" => Scheme::Socks4,
                    "socks4a" => Scheme::Socks4a,
                    "socks5" | "socks" => Scheme::Socks5,
                    "socks5h" => Scheme::Socks5h,
                    other => bail!("unsupported proxy scheme {other:?} in {s:?}"),
                };
                (scheme, rest)
            }
            None => (Scheme::Http, s),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let (userinfo, hostport) = match authority.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, authority),
        };
        let (user, pass) = match userinfo {
            Some(u) => match u.split_once(':') {
                Some((a, b)) => (Some(percent_decode(a)), Some(percent_decode(b))),
                None => (Some(percent_decode(u)), None),
            },
            None => (None, None),
        };
        let default_port = if scheme == Scheme::Https { 443 } else { 1080 };
        let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
            let end = r
                .find(']')
                .ok_or_else(|| anyhow!("bad proxy host in {s:?}"))?;
            let port = match &r[end + 1..] {
                "" => default_port,
                p => p
                    .strip_prefix(':')
                    .and_then(|p| p.parse().ok())
                    .ok_or_else(|| anyhow!("bad proxy port in {s:?}"))?,
            };
            (r[..end].to_string(), port)
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    p.parse().map_err(|_| anyhow!("bad proxy port in {s:?}"))?,
                ),
                None => (hostport.to_string(), default_port),
            }
        };
        if host.is_empty() {
            bail!("no host in proxy URL {s:?}");
        }
        Ok(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            user,
            pass,
        })
    }

    /// HTTP or HTTPS proxy (as opposed to SOCKS).
    pub fn is_http(&self) -> bool {
        matches!(self.scheme, Scheme::Http | Scheme::Https)
    }

    /// `Proxy-Authorization` value for HTTP proxies with credentials.
    pub fn authorization(&self) -> Option<String> {
        let user = self.user.as_deref()?;
        let creds = format!("{user}:{}", self.pass.as_deref().unwrap_or(""));
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(creds)
        ))
    }

    fn authority(&self) -> String {
        authority(&self.host, self.port)
    }
}

/// Shown without the password.
impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.scheme {
            Scheme::Http => "http",
            Scheme::Https => "https",
            Scheme::Socks4 => "socks4",
            Scheme::Socks4a => "socks4a",
            Scheme::Socks5 => "socks5",
            Scheme::Socks5h => "socks5h",
        };
        write!(f, "{scheme}://")?;
        if let Some(u) = &self.user {
            write!(f, "{u}{}@", if self.pass.is_some() { ":***" } else { "" })?;
        }
        write!(f, "{}", self.authority())
    }
}

/// Which upstream proxy to use for which request.
#[derive(Clone, Debug, Default)]
pub struct Proxies {
    pub http: Option<ProxyUrl>,
    pub https: Option<ProxyUrl>,
    no_proxy: Vec<String>,
}

impl Proxies {
    /// Reads the variables curl reads: `http_proxy` (lowercase only, as in
    /// curl), `https_proxy`/`HTTPS_PROXY`, `all_proxy`/`ALL_PROXY` as the
    /// fallback for both, and `no_proxy`/`NO_PROXY`. Lowercase wins; empty
    /// values count as unset.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let var = |names: &[&'static str]| {
            names
                .iter()
                .find_map(|&n| get(n).filter(|v| !v.trim().is_empty()).map(|v| (n, v)))
        };
        let all = var(&["all_proxy", "ALL_PROXY"]);
        let parse = |v: Option<(&str, String)>| -> Result<Option<ProxyUrl>> {
            v.or_else(|| all.clone())
                .map(|(name, v)| ProxyUrl::parse(&v).with_context(|| format!("in ${name}")))
                .transpose()
        };
        Ok(Self {
            http: parse(var(&["http_proxy"]))?,
            https: parse(var(&["https_proxy", "HTTPS_PROXY"]))?,
            no_proxy: parse_no_proxy(
                &var(&["no_proxy", "NO_PROXY"])
                    .map(|(_, v)| v)
                    .unwrap_or_default(),
            ),
        })
    }

    /// One proxy for every request (`--upstream-proxy`).
    pub fn fixed(url: ProxyUrl, no_proxy: &str) -> Self {
        Self {
            http: Some(url.clone()),
            https: Some(url),
            no_proxy: parse_no_proxy(no_proxy),
        }
    }

    pub fn set_no_proxy(&mut self, list: &str) {
        self.no_proxy = parse_no_proxy(list);
    }

    pub fn no_proxy(&self) -> &[String] {
        &self.no_proxy
    }

    pub fn is_empty(&self) -> bool {
        self.http.is_none() && self.https.is_none()
    }

    /// Drops proxies that `is_self` says point back at roxy itself (the
    /// variables roxy prints for its clients are often set in its own shell).
    /// Returns the dropped ones.
    pub fn drop_loops(&mut self, is_self: impl Fn(&ProxyUrl) -> bool) -> Vec<ProxyUrl> {
        let mut dropped = Vec::new();
        for p in [&mut self.http, &mut self.https] {
            if p.as_ref().is_some_and(&is_self) {
                let p = p.take().unwrap();
                if !dropped.contains(&p) {
                    dropped.push(p);
                }
            }
        }
        dropped
    }

    /// The proxy for a request to `host` (TLS or plain), honouring no_proxy.
    pub fn select(&self, tls: bool, host: &str) -> Option<&ProxyUrl> {
        let p = if tls { &self.https } else { &self.http }.as_ref()?;
        (!no_proxy_matches(&self.no_proxy, host)).then_some(p)
    }
}

fn parse_no_proxy(list: &str) -> Vec<String> {
    list.split([',', ' ', '\t'])
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .collect()
}

/// curl's no_proxy rules: `*` matches everything; a name matches the host
/// itself and its subdomains (a leading dot is optional); IP addresses
/// match exactly or by CIDR prefix (`10.0.0.0/8`, `fd00::/8`).
fn no_proxy_matches(list: &[String], host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host_ip: Option<IpAddr> = host.parse().ok();
    list.iter().any(|entry| {
        if entry == "*" {
            return true;
        }
        let entry = entry.trim_end_matches('.');
        if let Some(ip) = host_ip {
            let entry = entry.trim_start_matches('[').replace(']', "");
            let (net, bits) = match entry.split_once('/') {
                Some((n, b)) => match b.parse::<u32>() {
                    Ok(b) => (n.to_string(), Some(b)),
                    Err(_) => return false,
                },
                None => (entry.clone(), None),
            };
            return match net.parse::<IpAddr>() {
                Ok(net) => cidr_contains(net, bits, ip),
                Err(_) => false,
            };
        }
        let entry = entry.strip_prefix('.').unwrap_or(entry);
        !entry.is_empty()
            && (host == entry
                || (host.len() > entry.len()
                    && host.ends_with(entry)
                    && host.as_bytes()[host.len() - entry.len() - 1] == b'.'))
    })
}

fn cidr_contains(net: IpAddr, bits: Option<u32>, ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    match (net.to_canonical(), ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            let bits = bits.unwrap_or(32).min(32);
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            u32::from(n) & mask == u32::from(i) & mask
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            let bits = bits.unwrap_or(128).min(128);
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            u128::from(n) & mask == u128::from(i) & mask
        }
        _ => false,
    }
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Opens a connection to `host:port` through `proxy`. With an HTTP(S) proxy
/// and `tunnel == false` the connection goes only to the proxy, and the
/// caller sends absolute-form requests on it; otherwise the result is a
/// byte stream to the target (CONNECT tunnel or SOCKS).
pub async fn open(
    proxy: &ProxyUrl,
    tls: &TlsConnector,
    host: &str,
    port: u16,
    tunnel: bool,
) -> Result<Conn> {
    let tcp = timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((proxy.host.as_str(), proxy.port)),
    )
    .await
    .map_err(|_| anyhow!("connect to proxy {proxy} timed out"))?
    .with_context(|| format!("cannot connect to proxy {proxy}"))?;
    let _ = tcp.set_nodelay(true);

    let mut io: BoxIo = if proxy.scheme == Scheme::Https {
        let name = ServerName::try_from(proxy.host.clone())?;
        let s = timeout(CONNECT_TIMEOUT, tls.connect(name, tcp))
            .await
            .map_err(|_| anyhow!("TLS handshake with proxy {proxy} timed out"))?
            .with_context(|| {
                format!("TLS handshake with proxy {proxy} failed (--insecure skips verification)")
            })?;
        Box::new(s)
    } else {
        Box::new(tcp)
    };

    let result: Result<Conn> = timeout(CONNECT_TIMEOUT, async {
        match proxy.scheme {
            Scheme::Http | Scheme::Https => {
                let mut conn = Conn::new(io);
                if tunnel {
                    http_connect(&mut conn, proxy, host, port).await?;
                }
                Ok(conn)
            }
            Scheme::Socks5 | Scheme::Socks5h => {
                socks5(&mut io, proxy, host, port).await?;
                Ok(Conn::new(io))
            }
            Scheme::Socks4 | Scheme::Socks4a => {
                socks4(&mut io, proxy, host, port).await?;
                Ok(Conn::new(io))
            }
        }
    })
    .await
    .map_err(|_| anyhow!("proxy {proxy} timed out"))?;
    result.with_context(|| format!("via proxy {proxy}"))
}

async fn http_connect(conn: &mut Conn, proxy: &ProxyUrl, host: &str, port: u16) -> Result<()> {
    let target = authority(host, port);
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(auth) = proxy.authorization() {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    conn.io.write_all(req.as_bytes()).await?;
    conn.io.flush().await?;
    let res = conn
        .read_response()
        .await?
        .ok_or_else(|| anyhow!("proxy closed the connection after CONNECT"))?;
    if !(200..300).contains(&res.code) {
        let status = String::from_utf8_lossy(&res.raw);
        let status = status.lines().next().unwrap_or("").to_string();
        bail!("CONNECT {target} refused: {status}");
    }
    Ok(())
}

async fn resolve(host: &str, port: u16, v4_only: bool) -> Result<SocketAddr> {
    tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("cannot resolve {host}"))?
        .find(|a| !v4_only || a.is_ipv4())
        .ok_or_else(|| {
            anyhow!(
                "no {}address for {host}",
                if v4_only { "IPv4 " } else { "" }
            )
        })
}

async fn socks5(io: &mut BoxIo, proxy: &ProxyUrl, host: &str, port: u16) -> Result<()> {
    let auth = proxy.user.is_some();
    io.write_all(if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] })
        .await?;
    let mut reply = [0u8; 2];
    io.read_exact(&mut reply).await?;
    match reply {
        [5, 0] => {}
        [5, 2] if auth => {
            let user = proxy.user.as_deref().unwrap_or("").as_bytes();
            let pass = proxy.pass.as_deref().unwrap_or("").as_bytes();
            if user.len() > 255 || pass.len() > 255 {
                bail!("SOCKS5 user name or password too long");
            }
            let mut msg = vec![1, user.len() as u8];
            msg.extend_from_slice(user);
            msg.push(pass.len() as u8);
            msg.extend_from_slice(pass);
            io.write_all(&msg).await?;
            io.read_exact(&mut reply).await?;
            if reply[1] != 0 {
                bail!("SOCKS5 authentication failed");
            }
        }
        [5, 0xff] => bail!("SOCKS5 proxy accepts none of the offered authentication methods"),
        _ => bail!("not a SOCKS5 proxy (reply {reply:02x?})"),
    }

    let mut msg = vec![5, 1, 0];
    let ip = match host.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) if proxy.scheme == Scheme::Socks5 => Some(resolve(host, port, false).await?.ip()),
        Err(_) => None,
    };
    match ip {
        Some(IpAddr::V4(a)) => {
            msg.push(1);
            msg.extend_from_slice(&a.octets());
        }
        Some(IpAddr::V6(a)) => {
            msg.push(4);
            msg.extend_from_slice(&a.octets());
        }
        None => {
            if host.len() > 255 {
                bail!("host name too long for SOCKS5");
            }
            msg.push(3);
            msg.push(host.len() as u8);
            msg.extend_from_slice(host.as_bytes());
        }
    }
    msg.extend_from_slice(&port.to_be_bytes());
    io.write_all(&msg).await?;

    let mut head = [0u8; 4];
    io.read_exact(&mut head).await?;
    if head[0] != 5 {
        bail!("bad SOCKS5 reply");
    }
    if head[1] != 0 {
        let why = match head[1] {
            1 => "general failure",
            2 => "connection not allowed by ruleset",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown error",
        };
        bail!("SOCKS5 connect to {} failed: {why}", authority(host, port));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => io.read_u8().await? as usize,
        _ => bail!("bad SOCKS5 reply address type"),
    };
    let mut rest = vec![0u8; skip + 2];
    io.read_exact(&mut rest).await?;
    Ok(())
}

async fn socks4(io: &mut BoxIo, proxy: &ProxyUrl, host: &str, port: u16) -> Result<()> {
    let mut msg = vec![4, 1];
    msg.extend_from_slice(&port.to_be_bytes());
    let literal = host.parse::<IpAddr>().ok();
    let remote_dns = proxy.scheme == Scheme::Socks4a && literal.is_none();
    if remote_dns {
        msg.extend_from_slice(&[0, 0, 0, 1]);
    } else {
        let ip = match literal {
            Some(ip) => ip,
            None => resolve(host, port, true).await?.ip(),
        };
        let IpAddr::V4(v4) = ip.to_canonical() else {
            bail!("SOCKS4 supports IPv4 only");
        };
        msg.extend_from_slice(&v4.octets());
    }
    msg.extend_from_slice(proxy.user.as_deref().unwrap_or("").as_bytes());
    msg.push(0);
    if remote_dns {
        msg.extend_from_slice(host.as_bytes());
        msg.push(0);
    }
    io.write_all(&msg).await?;
    let mut reply = [0u8; 8];
    io.read_exact(&mut reply).await?;
    if reply[1] != 0x5a {
        bail!(
            "SOCKS4 connect to {} refused (code {:#04x})",
            authority(host, port),
            reply[1]
        );
    }
    Ok(())
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |name| vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())
    }

    #[test]
    fn parses_proxy_urls() {
        let p = ProxyUrl::parse("proxy.local").unwrap();
        assert_eq!(
            (p.scheme, p.host.as_str(), p.port),
            (Scheme::Http, "proxy.local", 1080)
        );
        let p = ProxyUrl::parse("https://u%40x:p%3As@Proxy:8443/").unwrap();
        assert_eq!(
            (p.scheme, p.host.as_str(), p.port),
            (Scheme::Https, "proxy", 8443)
        );
        assert_eq!(p.authorization().unwrap(), "Basic dUB4OnA6cw==");
        assert_eq!(p.to_string(), "https://u@x:***@proxy:8443");
        let p = ProxyUrl::parse("socks5h://[::1]").unwrap();
        assert_eq!(
            (p.scheme, p.host.as_str(), p.port),
            (Scheme::Socks5h, "::1", 1080)
        );
        assert_eq!(ProxyUrl::parse("https://h").unwrap().port, 443);
        assert!(ProxyUrl::parse("ftp://h").is_err());
        assert!(ProxyUrl::parse("http://h:x").is_err());
    }

    #[test]
    fn reads_env_like_curl() {
        // HTTP_PROXY (uppercase) is ignored, as in curl.
        let p = Proxies::from_env(env(&[("HTTP_PROXY", "a:1"), ("HTTPS_PROXY", "b:2")])).unwrap();
        assert!(p.http.is_none());
        assert_eq!(p.https.unwrap().host, "b");
        // Lowercase wins, all_proxy is the fallback, empty means unset.
        let p = Proxies::from_env(env(&[
            ("https_proxy", "lower:1"),
            ("HTTPS_PROXY", "upper:1"),
            ("http_proxy", ""),
            ("ALL_PROXY", "socks5://all:9"),
        ]))
        .unwrap();
        assert_eq!(p.https.unwrap().host, "lower");
        assert_eq!(p.http.unwrap().scheme, Scheme::Socks5);
        assert!(Proxies::from_env(env(&[])).unwrap().is_empty());
    }

    #[test]
    fn no_proxy_rules() {
        let l = parse_no_proxy("example.com, .internal,10.0.0.0/8 ,::1,192.168.1.5");
        assert!(no_proxy_matches(&l, "example.com"));
        assert!(no_proxy_matches(&l, "www.Example.com."));
        assert!(!no_proxy_matches(&l, "badexample.com"));
        assert!(no_proxy_matches(&l, "a.b.internal"));
        assert!(no_proxy_matches(&l, "internal"));
        assert!(no_proxy_matches(&l, "10.2.3.4"));
        assert!(!no_proxy_matches(&l, "11.2.3.4"));
        assert!(no_proxy_matches(&l, "::1"));
        assert!(no_proxy_matches(&l, "192.168.1.5"));
        assert!(!no_proxy_matches(&l, "192.168.1.6"));
        assert!(no_proxy_matches(&parse_no_proxy("*"), "anything"));
        let p = Proxies::fixed(ProxyUrl::parse("p:1").unwrap(), "localhost");
        assert!(p.select(true, "localhost").is_none());
        assert!(p.select(false, "example.org").is_some());
    }
}
