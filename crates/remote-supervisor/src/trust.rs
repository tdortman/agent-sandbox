//! Ephemeral session CA trust bundle setup and dynamic `sftp-server` discovery.

use std::{
    ffi::CStr,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use agent_sandbox_sysutil::remote::set_env_single_threaded;
use nix::unistd::{execv, execvp};

const SYSTEM_CA_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

const SFTP_SERVER_CANDIDATES: &[&CStr] = &[
    c"/usr/libexec/openssh/sftp-server",
    c"/usr/lib/openssh/sftp-server",
    c"/usr/lib/ssh/sftp-server",
    c"/run/current-system/sw/libexec/sftp-server",
];

/// Write the session CA PEM appended to the remote system's root CA bundle into
/// a mode-`0600` file under `<home>/.agent-sandbox-remote/` and export standard
/// TLS CA environment variables.
///
/// # Errors
/// Returns an I/O error if the trust file cannot be created or written.
pub fn install_session_ca(home: &str, pem: &[u8]) -> io::Result<PathBuf> {
    let dir = Path::new(home).join(".agent-sandbox-remote");
    let pid = std::process::id();
    for attempt in 0_u32..64 {
        let ca_path = dir.join(format!(".ca-{pid}-{attempt}.pem"));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&ca_path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        for sys_bundle in SYSTEM_CA_BUNDLES {
            if let Ok(existing) = fs::read(sys_bundle)
                && !existing.is_empty()
            {
                file.write_all(&existing)?;
                if !existing.ends_with(b"\n") {
                    file.write_all(b"\n")?;
                }
                break;
            }
        }
        file.write_all(pem)?;
        file.flush()?;
        let path_str = ca_path.to_string_lossy();
        for var in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "NODE_EXTRA_CA_CERTS",
            "GIT_SSL_CAINFO",
        ] {
            set_env_single_threaded(var, &path_str)?;
        }
        return Ok(ca_path);
    }
    Err(io::Error::other("cannot allocate session CA bundle path"))
}

/// Locate and `exec` OpenSSH's `sftp-server` across standard distro paths and
/// `PATH`.
///
/// # Errors
/// Returns an error if no `sftp-server` binary can be executed.
pub fn exec_sftp_server() -> io::Result<()> {
    let argv0 = c"sftp-server";
    for candidate in SFTP_SERVER_CANDIDATES {
        let _ = execv(candidate, &[argv0]);
    }
    execvp(argv0, &[argv0]).map(|_| ()).map_err(io::Error::from)
}
