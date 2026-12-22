//! Root CA management and on-the-fly leaf certificate generation.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use time::{Duration, OffsetDateTime};

pub const CA_COMMON_NAME: &str = "roxy MITM CA";
const CA_CERT_FILE: &str = "roxy-ca.crt"; // PEM
const CA_DER_FILE: &str = "roxy-ca.cer"; // DER (handy for Windows / mobile)
const CA_KEY_FILE: &str = "roxy-ca.key"; // PEM, PKCS#8

pub struct CertAuthority {
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    pub cert_path: PathBuf,
    pub der_path: PathBuf,
}

impl CertAuthority {
    /// Loads the CA from `dir`, generating it on first start.
    /// Returns the CA and `true` if it was freshly created.
    pub fn load_or_create(dir: &Path) -> Result<(Self, bool)> {
        fs::create_dir_all(dir)
            .with_context(|| format!("cannot create config dir {}", dir.display()))?;
        let dir = dir.canonicalize()?;
        let cert_path = dir.join(CA_CERT_FILE);
        let der_path = dir.join(CA_DER_FILE);
        let key_path = dir.join(CA_KEY_FILE);

        if cert_path.exists() && key_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("cannot read {}", cert_path.display()))?;
            let key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("cannot read {}", key_path.display()))?;
            let key = KeyPair::from_pem(&key_pem).context("invalid CA private key")?;
            let ca_der = CertificateDer::from_pem_slice(cert_pem.as_bytes())
                .map_err(|e| anyhow!("invalid CA certificate: {e:?}"))?;
            let issuer =
                Issuer::from_ca_cert_pem(&cert_pem, key).context("cannot use CA certificate")?;
            if !der_path.exists() {
                fs::write(&der_path, ca_der.as_ref())?;
            }
            return Ok((Self::new(issuer, ca_der, cert_path, der_path), false));
        }

        let key = KeyPair::generate()?;
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, CA_COMMON_NAME);
        dn.push(DnType::OrganizationName, "roxy");
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(3650);
        let cert = params.self_signed(&key)?;

        fs::write(&cert_path, cert.pem())?;
        fs::write(&der_path, cert.der().as_ref())?;
        write_private(&key_path, key.serialize_pem().as_bytes())?;

        let ca_der = cert.der().clone();
        let issuer = Issuer::new(params, key);
        Ok((Self::new(issuer, ca_der, cert_path, der_path), true))
    }

    fn new(
        issuer: Issuer<'static, KeyPair>,
        ca_der: CertificateDer<'static>,
        cert_path: PathBuf,
        der_path: PathBuf,
    ) -> Self {
        Self {
            issuer,
            ca_der,
            cache: Mutex::new(HashMap::new()),
            cert_path,
            der_path,
        }
    }

    pub fn cert_pem(&self) -> Result<Vec<u8>> {
        Ok(fs::read(&self.cert_path)?)
    }

    pub fn cert_der(&self) -> &[u8] {
        self.ca_der.as_ref()
    }

    /// Returns (cached) server certificate + key for `host`, signed by the CA.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut cache = self.cache.lock().unwrap();
        if let Some(ck) = cache.get(&host) {
            return Ok(ck.clone());
        }

        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.clone()])
            .with_context(|| format!("cannot build certificate for {host:?}"))?;
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host.as_str());
        dn.push(DnType::OrganizationName, "roxy");
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        // Apple platforms reject leaf certificates valid for more than 398 days.
        params.not_after = now + Duration::days(365);
        let cert = params.signed_by(&key, &self.issuer)?;

        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&key_der)
            .map_err(|e| anyhow!("unsupported key: {e}"))?;
        let ck = Arc::new(CertifiedKey::new(
            vec![cert.der().clone(), self.ca_der.clone()],
            signing_key,
        ));
        cache.insert(host, ck.clone());
        Ok(ck)
    }
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
    }
    #[cfg(not(unix))]
    fs::write(path, data)?;
    Ok(())
}
