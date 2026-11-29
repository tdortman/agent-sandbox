//! On-the-fly TLS certificate issuance and caching for intercepted hosts.
//!
//! Issues self-signed certificates for claimed hostnames so the transparent
//! proxy can terminate TLS on behalf of the sandboxed client.
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use rama_tls_rustls::dep::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rcgen::{CertificateParams, Issuer, KeyPair};
use thiserror::Error;

/// Failure loading the interception CA or issuing a leaf certificate.
#[derive(Debug, Error)]
pub enum CertificateError {
    /// The CA certificate or signing operation was invalid.

    #[error("invalid CA certificate: {0}")]
    Certificate(#[from] rcgen::Error),

    /// The CA private key is invalid.

    #[error("invalid CA private key: {0}")]
    Key(rcgen::Error),

    /// The CA certificate PEM does not contain a certificate.

    #[error("CA certificate PEM does not contain a certificate")]
    MissingCertificate,

    /// The issued private key is not a supported DER key.

    #[error("issued private key is not a supported DER key")]
    IssuedKey,
}

#[derive(Clone, Eq, Hash, PartialEq)]
struct CertificateCacheKey {
    server_name: String,
    algorithm: LeafKeyAlgorithm,
}

/// Upper bound on cached leaf certificates, so SNI names chosen by a client
/// cannot grow the cache without limit.
const CERTIFICATE_CACHE_CAPACITY: usize = 512;

/// Issues and caches leaf certificates signed by a loaded interception CA.
#[derive(Clone)]
pub struct CertificateIssuer {
    ca_issuer: Arc<Issuer<'static, KeyPair>>,
    ca_certificate_der: CertificateDer<'static>,
    cache: Arc<Mutex<HashMap<CertificateCacheKey, Arc<IssuedCertificate>>>>,
}

/// The leaf public key algorithm, independent of the CA's signing algorithm.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum LeafKeyAlgorithm {
    EcdsaP256,
    EcdsaP384,
    Rsa,
}

/// A leaf certificate chain and matching private key issued for one SNI name.
#[derive(Clone)]
pub struct IssuedCertificate {
    /// The leaf certificate followed by the CA certificate.
    pub certificate_chain: Vec<CertificateDer<'static>>,

    /// The leaf private key.
    pub private_key: Arc<PrivateKeyDer<'static>>,
}

impl std::fmt::Debug for CertificateIssuer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CertificateIssuer")
    }
}

impl CertificateIssuer {
    /// Load an interception CA certificate and private key from PEM.
    ///
    /// # Errors
    ///
    /// Returns an error when either PEM input is malformed or the CA
    /// certificate cannot be used for signing.
    pub fn from_pem(
        certificate_pem: &str,
        private_key_pem: &str,
    ) -> Result<Self, CertificateError> {
        let mut certificates = CertificateDer::pem_slice_iter(certificate_pem.as_bytes());

        let ca_certificate_der = certificates
            .next()
            .ok_or(CertificateError::MissingCertificate)?
            .map_err(|_| CertificateError::MissingCertificate)?
            .into_owned();

        let ca_key = KeyPair::from_pem(private_key_pem).map_err(CertificateError::Key)?;
        let ca_issuer = Issuer::from_ca_cert_pem(certificate_pem, ca_key)?;

        Ok(Self {
            ca_issuer: Arc::new(ca_issuer),
            ca_certificate_der,
            cache: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Issue or retrieve a cached leaf certificate for an SNI name.
    ///
    /// # Errors
    ///
    /// Returns an error when the SNI name cannot be signed with the
    /// configured CA.
    pub fn issue(&self, server_name: &str) -> Result<Arc<IssuedCertificate>, CertificateError> {
        self.issue_with_algorithm(server_name, LeafKeyAlgorithm::EcdsaP256)
    }

    pub(crate) fn issue_with_algorithm(
        &self,
        server_name: &str,
        algorithm: LeafKeyAlgorithm,
    ) -> Result<Arc<IssuedCertificate>, CertificateError> {
        let server_name = normalize_server_name(server_name);
        let cache_key = CertificateCacheKey {
            server_name: server_name.clone(),
            algorithm,
        };

        let cached = self
            .cache
            .lock()
            .map_err(|_| CertificateError::MissingCertificate)?
            .get(&cache_key)
            .cloned();

        if let Some(certificate) = cached {
            return Ok(certificate);
        }

        let mut params = CertificateParams::new(vec![server_name])?;
        // RFC 5280 requires the Authority Key Identifier in CA-issued
        // certificates. Strict verifiers, such as Python 3.13+ by
        // default, reject leaves without it.
        params.use_authority_key_identifier_extension = true;
        let key_pair = KeyPair::generate_for(match algorithm {
            LeafKeyAlgorithm::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            LeafKeyAlgorithm::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            LeafKeyAlgorithm::Rsa => &rcgen::PKCS_RSA_SHA256,
        })?;
        let certificate = params.signed_by(&key_pair, &self.ca_issuer)?;

        let private_key = PrivateKeyDer::try_from(key_pair.serialize_der())
            .map_err(|_| CertificateError::IssuedKey)?;

        let issued = Arc::new(IssuedCertificate {
            certificate_chain: vec![
                CertificateDer::from(certificate.der().to_vec()),
                self.ca_certificate_der.clone(),
            ],
            private_key: Arc::new(private_key),
        });

        let mut cache = self
            .cache
            .lock()
            .map_err(|_| CertificateError::MissingCertificate)?;

        // shortcut: evicts an arbitrary entry, not the least recently used;
        // upgrade if hit rate matters.
        if cache.len() >= CERTIFICATE_CACHE_CAPACITY
            && !cache.contains_key(&cache_key)
            && let Some(evicted) = cache.keys().next().cloned()
        {
            cache.remove(&evicted);
        }

        cache.insert(cache_key, issued.clone());
        drop(cache);

        Ok(issued)
    }
}

fn normalize_server_name(server_name: &str) -> String {
    server_name.trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    use super::{CERTIFICATE_CACHE_CAPACITY, CertificateIssuer, normalize_server_name};

    #[test]
    fn issued_leaves_carry_authority_key_identifier() {
        // DER encoding of the id-ce-authorityKeyIdentifier OID, 2.5.29.35.
        const AUTHORITY_KEY_IDENTIFIER: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x23];

        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer =
            CertificateIssuer::from_pem(&ca.pem(), &ca_key.serialize_pem()).expect("issuer");

        let leaf = issuer.issue("example.com").expect("leaf");
        let der = leaf.certificate_chain[0].as_ref();
        assert!(
            der.windows(AUTHORITY_KEY_IDENTIFIER.len())
                .any(|window| window == AUTHORITY_KEY_IDENTIFIER),
            "strict verifiers reject leaves without an Authority Key Identifier"
        );
    }

    #[test]
    fn normalizes_sni_names_for_cache_keys() {
        assert_eq!(normalize_server_name("Example.COM."), "example.com");
    }

    #[test]
    fn certificate_cache_stays_bounded_and_serves_fresh_names() {
        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).expect("CA certificate");
        let issuer =
            CertificateIssuer::from_pem(&ca.pem(), &ca_key.serialize_pem()).expect("issuer");

        for index in 0..=CERTIFICATE_CACHE_CAPACITY + 8 {
            issuer
                .issue(&format!("host-{index}.example"))
                .expect("leaf");
        }

        assert_eq!(
            issuer.cache.lock().expect("cache lock").len(),
            CERTIFICATE_CACHE_CAPACITY
        );

        issuer.issue("fresh.example").expect("fresh leaf");
        assert!(issuer.cache.lock().expect("cache lock").len() <= CERTIFICATE_CACHE_CAPACITY);
    }
}
