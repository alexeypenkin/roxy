//! roxy: a logging proxy for HTTP, HTTPS, WS and WSS traffic.

mod ca;
mod http;
mod instructions;
mod mime;
mod multipart;
mod proxy;
mod recorder;
mod sniff;
mod upstream;
mod ws;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::Parser;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;

use crate::ca::CertAuthority;
use crate::proxy::Ctx;
use crate::recorder::Recorder;

#[derive(Parser, Debug)]
#[command(
    name = "roxy",
    version,
    about = "Logging proxy for HTTP, HTTPS, WS and WSS traffic"
)]
struct Args {
    /// Address to listen on (use 0.0.0.0 or :: to accept remote clients)
    #[arg(short, long, default_value = "127.0.0.1")]
    listen: IpAddr,

    /// Port to listen on
    #[arg(short, long, default_value_t = 8883)]
    port: u16,

    /// Directory holding the CA certificate and key (created if missing)
    #[arg(long, default_value = "config")]
    config_dir: PathBuf,

    /// Directory for access.log and recorded traffic (created if missing)
    #[arg(long, default_value = "log")]
    log_dir: PathBuf,

    /// Maximum length of the escaped request path in recorded file names
    #[arg(long, default_value_t = 120)]
    max_path_len: usize,

    /// Split multipart request/response bodies into per-part files when
    /// the (decoded) body is at most this many megabytes
    #[arg(long, default_value_t = 20, value_name = "MB")]
    multipart_max_mb: u64,

    /// Do not verify upstream server certificates
    #[arg(short = 'k', long)]
    insecure: bool,

    /// Send all upstream traffic through this proxy instead of the one from
    /// the environment (http_proxy, https_proxy, all_proxy). Schemes: http,
    /// https, socks4, socks4a, socks5, socks5h
    #[arg(long, value_name = "URL", conflicts_with = "no_upstream_proxy")]
    upstream_proxy: Option<String>,

    /// Hosts to reach without the upstream proxy, like no_proxy (overrides
    /// no_proxy/NO_PROXY)
    #[arg(long, value_name = "LIST")]
    upstream_no_proxy: Option<String>,

    /// Connect to servers directly, ignoring the proxy environment variables
    #[arg(long)]
    no_upstream_proxy: bool,

    /// Store bodies exactly as transferred (do not undo gzip/deflate/br)
    #[arg(long)]
    raw_bodies: bool,

    /// Print trust-store instructions even if the CA already exists
    #[arg(long)]
    show_trust: bool,

    /// Do not echo access log lines to stdout
    #[arg(short, long)]
    quiet: bool,

    /// Print connection-level errors to stderr
    #[arg(short, long)]
    verbose: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    // ring lacks post-quantum key exchange (hence deprecated), irrelevant for a local debugging proxy.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let (ca, created) = CertAuthority::load_or_create(&args.config_dir)?;
    let session = chrono::Local::now().format("%Y%m%d_%H%M").to_string();
    let rec = Recorder::new(&args.log_dir, session, args.max_path_len, args.quiet)
        .with_context(|| format!("cannot initialise log dir {}", args.log_dir.display()))?;

    let addr = SocketAddr::new(args.listen, args.port);
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on {addr}"))?;

    let proxies = upstream_proxies(&args)?;

    let proxy_host = if args.listen.is_unspecified() {
        "127.0.0.1".to_string()
    } else if args.listen.is_ipv6() {
        format!("[{}]", args.listen)
    } else {
        args.listen.to_string()
    };
    let proxy_url = format!("http://{proxy_host}:{}", args.port);

    if created {
        println!(
            "roxy: generated a new CA certificate in {}",
            ca.cert_path.parent().unwrap().display()
        );
    }
    if created || args.show_trust {
        print!("{}", instructions::trust_store(&ca.cert_path, &ca.der_path));
    }
    print!("{}", instructions::environment(&proxy_url, &ca.cert_path));
    println!();
    println!(
        "roxy listening on {addr}{}",
        if args.listen.is_unspecified() {
            " (all interfaces)"
        } else {
            ""
        }
    );
    println!(
        "  CA certificate : {}{}",
        ca.cert_path.display(),
        if created {
            ""
        } else {
            "  (--show-trust for install instructions)"
        }
    );
    println!(
        "  access log     : {}",
        rec.log_dir().join("access.log").display()
    );
    println!(
        "  traffic        : {}",
        rec.log_dir()
            .join("<client_ip>")
            .join(rec.session())
            .display()
    );
    print_upstream(&proxies);
    if args.insecure {
        println!("  WARNING        : upstream certificates are NOT verified (--insecure)");
    }
    println!();

    let ctx = Arc::new(Ctx {
        ca,
        rec,
        tls: TlsConnector::from(Arc::new(client_config(provider.clone(), args.insecure)?)),
        provider,
        body_options: recorder::BodyOptions {
            decode: !args.raw_bodies,
            multipart_max: args.multipart_max_mb.saturating_mul(1024 * 1024),
        },
        proxies,
        verbose: args.verbose,
    });

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(x) => x,
                    Err(e) => { eprintln!("roxy: accept failed: {e}"); continue; }
                };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    if let Err(e) = proxy::handle_client(stream, peer, ctx.clone()).await
                        && ctx.verbose
                    {
                        eprintln!("roxy: {}: {e:#}", peer.ip().to_canonical());
                    }
                });
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\nroxy: shutting down");
                return Ok(());
            }
        }
    }
}

/// Upstream proxies from the options or, as curl reads them, from the
/// environment. Proxies pointing back at roxy itself are dropped.
fn upstream_proxies(args: &Args) -> Result<upstream::Proxies> {
    let mut proxies = if args.no_upstream_proxy {
        upstream::Proxies::default()
    } else if let Some(url) = &args.upstream_proxy {
        let url = upstream::ProxyUrl::parse(url).context("in --upstream-proxy")?;
        upstream::Proxies::fixed(url, "")
    } else {
        upstream::Proxies::from_env(|name| std::env::var(name).ok())?
    };
    if args.upstream_proxy.is_some() || args.upstream_no_proxy.is_some() {
        let list = args.upstream_no_proxy.clone().or_else(|| {
            ["no_proxy", "NO_PROXY"]
                .iter()
                .find_map(|n| std::env::var(n).ok().filter(|v| !v.trim().is_empty()))
        });
        proxies.set_no_proxy(&list.unwrap_or_default());
    }
    let is_self = |p: &upstream::ProxyUrl| {
        if p.port != args.port {
            return false;
        }
        let host = p.host.trim_end_matches('.');
        match host.parse::<IpAddr>() {
            Ok(ip) => ip.is_loopback() || ip.is_unspecified() || ip == args.listen,
            Err(_) => host == "localhost" || host.ends_with(".localhost"),
        }
    };
    for p in proxies.drop_loops(is_self) {
        eprintln!(
            "roxy: ignoring upstream proxy {p}: it is roxy itself (set by the proxy \
             environment variables of this shell?)"
        );
    }
    Ok(proxies)
}

fn print_upstream(proxies: &upstream::Proxies) {
    if proxies.is_empty() {
        return;
    }
    let show = |p: &Option<upstream::ProxyUrl>| {
        p.as_ref().map_or("direct".to_string(), ToString::to_string)
    };
    if proxies.http == proxies.https {
        println!("  upstream proxy : {}", show(&proxies.http));
    } else {
        println!(
            "  upstream proxy : http {}, https {}",
            show(&proxies.http),
            show(&proxies.https)
        );
    }
    if !proxies.no_proxy().is_empty() {
        println!("  no proxy for   : {}", proxies.no_proxy().join(","));
    }
}

fn client_config(provider: Arc<CryptoProvider>, insecure: bool) -> Result<ClientConfig> {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let mut config = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
