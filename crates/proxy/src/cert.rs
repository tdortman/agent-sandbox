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
use rustls::sign::CertifiedKey;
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

/// Per-algorithm leaf certificate caches so lookups borrow `&str` without
/// allocating a cache key on hits.
#[derive(Default)]
struct CertificateCache {
    ecdsa_p256: HashMap<String, Arc<CertifiedKey>>,
    ecdsa_p384: HashMap<String, Arc<CertifiedKey>>,
    rsa: HashMap<String, Arc<CertifiedKey>>,
}

impl CertificateCache {
    const fn map_mut(
        &mut self,
        algorithm: LeafKeyAlgorithm,
    ) -> &mut HashMap<String, Arc<CertifiedKey>> {
        match algorithm {
            LeafKeyAlgorithm::EcdsaP256 => &mut self.ecdsa_p256,
            LeafKeyAlgorithm::EcdsaP384 => &mut self.ecdsa_p384,
            LeafKeyAlgorithm::Rsa => &mut self.rsa,
        }
    }

    fn total_len(&self) -> usize {
        self.ecdsa_p256.len() + self.ecdsa_p384.len() + self.rsa.len()
    }

    fn evict_one(&mut self) {
        if self.ecdsa_p256.extract_if(|_, _| true).next().is_some()
            || self.ecdsa_p384.extract_if(|_, _| true).next().is_some()
        {
            return;
        }
        self.rsa.extract_if(|_, _| true).next();
    }
}

/// Upper bound on cached leaf certificates, so SNI names chosen by a client
/// cannot grow the cache without limit.
const CERTIFICATE_CACHE_CAPACITY: usize = 512;

/// Issues and caches leaf certificates signed by a loaded interception CA.
/// Clones share the CA and the cache.
#[derive(Clone)]
pub struct CertificateIssuer {
    authority: Arc<Authority>,
}

/// The loaded interception CA and the leaves it issued.
struct Authority {
    issuer: Issuer<'static, KeyPair>,
    certificate_der: CertificateDer<'static>,
    cache: Mutex<CertificateCache>,
}

/// The leaf public key algorithm, independent of the CA's signing algorithm.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum LeafKeyAlgorithm {
    EcdsaP256,
    EcdsaP384,
    Rsa,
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
            authority: Arc::new(Authority {
                issuer: ca_issuer,
                certificate_der: ca_certificate_der,
                cache: Mutex::new(CertificateCache::default()),
            }),
        })
    }

    /// Issue or retrieve a cached leaf certificate for an SNI name, chained to
    /// the CA and paired with its signing key.
    ///
    /// # Errors
    ///
    /// Returns an error when the SNI name cannot be signed with the
    /// configured CA.
    pub(crate) fn issue(
        &self,
        server_name: &str,
        algorithm: LeafKeyAlgorithm,
    ) -> Result<Arc<CertifiedKey>, CertificateError> {
        let trimmed = server_name.trim_end_matches('.');
        let mut lower_buf = [0_u8; 256];
        let owned_lower;
        let normalized = if !trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
            trimmed
        } else if trimmed.len() <= lower_buf.len() {
            for (dst, src) in lower_buf[..trimmed.len()].iter_mut().zip(trimmed.bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            std::str::from_utf8(&lower_buf[..trimmed.len()])
                .map_err(|_| CertificateError::MissingCertificate)?
        } else {
            owned_lower = trimmed.to_ascii_lowercase();
            owned_lower.as_str()
        };

        let cached = self
            .authority
            .cache
            .lock()
            .map_err(|_| CertificateError::MissingCertificate)?
            .map_mut(algorithm)
            .get(normalized)
            .cloned();

        if let Some(certificate) = cached {
            return Ok(certificate);
        }

        let owned_name = normalized.to_owned();
        let mut params = CertificateParams::new(vec![owned_name.clone()])?;
        // RFC 5280 requires the Authority Key Identifier in CA-issued
        // certificates. Strict verifiers, such as Python 3.13+ by
        // default, reject leaves without it.
        params.use_authority_key_identifier_extension = true;
        let key_pair = KeyPair::generate_for(match algorithm {
            LeafKeyAlgorithm::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            LeafKeyAlgorithm::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
            LeafKeyAlgorithm::Rsa => &rcgen::PKCS_RSA_SHA256,
        })?;
        let certificate = params.signed_by(&key_pair, &self.authority.issuer)?;

        let private_key = PrivateKeyDer::try_from(key_pair.serialize_der())
            .map_err(|_| CertificateError::IssuedKey)?;
        let signing_key = rustls::crypto::ring::sign::any_supported_type(&private_key)
            .map_err(|_| CertificateError::IssuedKey)?;

        let issued = Arc::new(CertifiedKey::new(
            vec![certificate.into(), self.authority.certificate_der.clone()],
            signing_key,
        ));

        let mut cache = self
            .authority
            .cache
            .lock()
            .map_err(|_| CertificateError::MissingCertificate)?;

        // shortcut: evicts an arbitrary entry, not the least recently used;
        // upgrade if hit rate matters.
        if cache.total_len() >= CERTIFICATE_CACHE_CAPACITY
            && !cache.map_mut(algorithm).contains_key(&owned_name)
        {
            cache.evict_one();
        }

        cache.map_mut(algorithm).insert(owned_name, issued.clone());
        drop(cache);

        Ok(issued)
    }
}
