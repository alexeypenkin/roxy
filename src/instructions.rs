//! Human-readable setup instructions printed at startup.

use std::path::Path;

use crate::ca::CA_COMMON_NAME;

pub fn trust_store(crt: &Path, cer: &Path) -> String {
    let crt = crt.display();
    let cer = cer.display();
    format!(
        r#"
================ Trust the roxy CA certificate ================
roxy decrypts HTTPS/WSS with certificates signed by its own CA:
  PEM: {crt}
  DER: {cer}
Clients must trust it, otherwise HTTPS requests will fail.
(While roxy runs, plain-HTTP clients can also download it from
 http://<proxy>/roxy-ca.crt or http://<proxy>/roxy-ca.cer)

Ubuntu / Debian:
  sudo cp "{crt}" /usr/local/share/ca-certificates/roxy-ca.crt
  sudo update-ca-certificates
  # Chrome/Chromium use the NSS database (sudo apt install libnss3-tools):
  certutil -d sql:$HOME/.pki/nssdb -A -t "C,," -n "{CA_COMMON_NAME}" -i "{crt}"
  # Firefox: Settings > Privacy & Security > Certificates > View Certificates >
  #          Authorities > Import... and tick "Trust this CA to identify websites"
  # Remove: sudo rm /usr/local/share/ca-certificates/roxy-ca.crt && sudo update-ca-certificates --fresh

macOS:
  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "{crt}"
  # Remove: sudo security delete-certificate -c "{CA_COMMON_NAME}" /Library/Keychains/System.keychain

Windows (elevated cmd/PowerShell, machine-wide):
  certutil -addstore -f Root "{cer}"
  # or for the current user only (no admin):  certutil -user -addstore Root "{cer}"
  # Remove: certutil -delstore Root "{CA_COMMON_NAME}"

Runtimes with their own trust store:
  Java:    keytool -importcert -cacerts -alias roxy -file "{crt}"
  Node.js, Python, curl: see the environment variables below.
================================================================
"#
    )
}

pub fn environment(proxy: &str, crt: &Path) -> String {
    let crt = crt.display();
    format!(
        r#"
============ Make HTTP clients use roxy ============
Linux / macOS (bash, zsh):
  export http_proxy={proxy} https_proxy={proxy}
  export HTTP_PROXY={proxy} HTTPS_PROXY={proxy}
  unset no_proxy NO_PROXY
  # for tools that do not read the system trust store:
  export NODE_EXTRA_CA_CERTS="{crt}"
  export REQUESTS_CA_BUNDLE="{crt}" SSL_CERT_FILE="{crt}" CURL_CA_BUNDLE="{crt}"
  # recent Node.js honours the proxy variables only with:
  export NODE_USE_ENV_PROXY=1

Windows PowerShell:
  $env:HTTP_PROXY="{proxy}"; $env:HTTPS_PROXY="{proxy}"
  $env:NODE_EXTRA_CA_CERTS="{crt}"; $env:REQUESTS_CA_BUNDLE="{crt}"

Windows cmd:
  set HTTP_PROXY={proxy}
  set HTTPS_PROXY={proxy}
  set NODE_EXTRA_CA_CERTS={crt}

Note: SSL_CERT_FILE / REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE *replace* the default
CA bundle, so hosts that bypass roxy (no_proxy) will then fail TLS verification.

Quick test:  curl -x {proxy} --cacert "{crt}" https://example.com/
====================================================
"#
    )
}
