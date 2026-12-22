//! Persistent ECH key material and DNS configuration for the transparent proxy.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::Arc,
};

use ring::rand::SecureRandom as _;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519PrivateKey};

use crate::http3::BoxError;

/// Directory containing the proxy's persistent ECH key and configuration.
pub const DEFAULT_ECH_STATE_DIR: &str = "/run/agent-sandbox";

const CONFIG_FILE: &str = "ech-config-list";
const PRIVATE_KEY_FILE: &str = "ech-private-key";
const PUBLIC_NAME: &[u8] = b"proxy.agent-sandbox.invalid";

/// One HPKE cipher suite advertised in the proxy ECH configuration.
struct EchCipherSuite {
    kdf_id: u16,
    aead_id: u16,
}

const CIPHER_SUITES: &[EchCipherSuite] = &[
    EchCipherSuite {
        kdf_id: 0x0001,
        aead_id: 0x0002,
    },
    EchCipherSuite {
        kdf_id: 0x0001,
        aead_id: 0x0001,
    },
];

/// One downstream ECH value: the client-facing configuration and the
/// matching private key.
///
/// Built once from the persisted key material and shared by the TCP and
/// HTTP/3 legs, so both terminate ECH with identical key material.
#[derive(Clone)]
pub struct DownstreamEch {
    /// The client-facing ECH configuration list.
    pub config_list: Arc<Vec<u8>>,

    /// The matching X25519 private key.
    pub private_key: [u8; 32],
}

impl DownstreamEch {
    /// Build the rustls ECH keys for one downstream TLS configuration.
    ///
    /// # Errors
    ///
    /// Returns the first rustls error produced while building an
    /// `EchKeys` value for a supported HPKE suite.
    pub fn ech_keys(&self) -> Result<Vec<rustls::server::ech::EchKeys>, BoxError> {
        crate::http3::ECH_SUPPORTED_SUITES
            .iter()
            .map(|hpke| {
                rustls::server::ech::EchKeys::new(
                    rustls::pki_types::EchConfigListBytes::from(self.config_list.as_slice()),
                    &self.private_key,
                    *hpke,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(BoxError::from)
    }
}

/// Load the persisted ECH key or generate it atomically on first use.
///
/// The public configuration is regenerated from the private key on every load
/// so the two files cannot drift apart after a partially completed write.
///
/// # Errors
///
/// Returns an I/O error when the state directory or either state file cannot be
/// created, read, or updated, or when persisted key material is invalid.
pub fn load_or_generate(state_dir: &Path) -> io::Result<DownstreamEch> {
    fs::create_dir_all(state_dir)?;
    let config_path = state_dir.join(CONFIG_FILE);
    let private_key_path = state_dir.join(PRIVATE_KEY_FILE);

    for _ in 0..2 {
        let private_key = match fs::read(&private_key_path) {
            Ok(private_key) => Some(private_key),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };

        let private_key: [u8; 32] = if let Some(private_key) = private_key {
            private_key.try_into().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid ECH private key length")
            })?
        } else {
            let private_key = generate_x25519_private_key()?.to_bytes();
            if let Err(error) = write_atomic(&private_key_path, &private_key, 0o600, true) {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    continue;
                }
                return Err(error);
            }
            private_key
        };

        let key = X25519PrivateKey::from(private_key);
        let public_key = X25519PublicKey::from(&key).to_bytes();
        let config_list = encode_config_list(&public_key);
        write_atomic(&config_path, &config_list, 0o644, false)?;

        return Ok(DownstreamEch {
            config_list: Arc::new(config_list),
            private_key,
        });
    }

    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "ECH private key race persisted across retry",
    ))
}

/// Generate a fresh X25519 private key from the operating system RNG.
fn generate_x25519_private_key() -> io::Result<X25519PrivateKey> {
    let mut bytes = [0_u8; 32];

    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("secure RNG failure"))?;

    Ok(X25519PrivateKey::from(bytes))
}

fn write_atomic(path: &Path, contents: &[u8], mode: u32, noclobber: bool) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ECH state path has no parent")
    })?;

    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;

    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;

    if noclobber {
        temporary
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
    } else {
        temporary.persist(path).map_err(|error| error.error)?;
    }

    Ok(())
}

/// Encode the proxy's ECH configuration in RFC 9849 wire format.
///
/// The result is an `ECHConfigList` containing one version `0xfe0d`
/// `ECHConfig` with config ID `1`, an `X25519 KEM` public key, the
/// `HKDF-SHA256/AES-256-GCM` cipher suite followed by the compatibility
/// `HKDF-SHA256/AES-128-GCM` suite, the proxy's synthetic public name, and no
/// extensions. The outer two-byte length is the redundant list length required
/// by RFC 9848 for the DNS `ech` `SvcParam`.
fn encode_config_list(public_key: &[u8; 32]) -> Vec<u8> {
    let cipher_suites_len = 4 * CIPHER_SUITES.len();

    let config_data_len =
        1 + 2 + 2 + public_key.len() + 2 + cipher_suites_len + 1 + 1 + PUBLIC_NAME.len() + 2;

    let config_len = 4 + config_data_len;
    let mut config = Vec::with_capacity(2 + config_len);

    push_u16(
        &mut config,
        u16::try_from(config_len).expect("ECH config length fits in u16"),
    );

    push_u16(&mut config, 0xFE0D);

    push_u16(
        &mut config,
        u16::try_from(config_data_len).expect("ECH config data length fits in u16"),
    );

    config.push(1);
    push_u16(&mut config, 0x0020);

    push_u16(
        &mut config,
        u16::try_from(public_key.len()).expect("ECH public key length fits in u16"),
    );

    config.extend_from_slice(public_key);

    push_u16(
        &mut config,
        u16::try_from(cipher_suites_len).expect("ECH cipher suites length fits in u16"),
    );

    for suite in CIPHER_SUITES {
        push_u16(&mut config, suite.kdf_id);
        push_u16(&mut config, suite.aead_id);
    }

    config.push(0);
    config.push(u8::try_from(PUBLIC_NAME.len()).expect("ECH public name length fits in u8"));
    config.extend_from_slice(PUBLIC_NAME);
    push_u16(&mut config, 0);
    config
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}
