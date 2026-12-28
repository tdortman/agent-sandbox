//! SSH configuration resolution, custody inventory, and caching.
//!
//! Resolves remote hosts and jump hosts via `ssh -F <config> -G -v`, computes
//! custody key fingerprints, protects `~/.ssh`, `Include` files, `ControlPath`
//! sockets, agent sockets, and Kerberos caches, and handles offline DNS and
//! OpenSSH `%` tokens without bricking local sandboxes.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsStr,
    io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use agent_sandbox_core::hosts::canonicalize_ip;
use nix::{
    errno::Errno,
    sys::signal::{Signal, killpg},
    unistd::{Pid, Uid, User},
};
use ring::digest::{SHA256, digest};
use serde::Serialize;
use tokio::process::{Child, Command};
use tracing::warn;

use crate::{lock, ssh_args::locked_ssh_args};

type ErrMsg = Box<dyn std::error::Error + Send + Sync>;

pub fn io_err(kind: io::ErrorKind, msg: impl Into<ErrMsg>) -> io::Error {
    io::Error::new(kind, msg)
}
pub fn invalid_input(msg: impl Into<ErrMsg>) -> io::Error {
    io_err(io::ErrorKind::InvalidInput, msg)
}
pub fn invalid_data(msg: impl Into<ErrMsg>) -> io::Error {
    io_err(io::ErrorKind::InvalidData, msg)
}
pub fn denied(msg: impl Into<ErrMsg>) -> io::Error {
    io_err(io::ErrorKind::PermissionDenied, msg)
}
pub fn eof(msg: &'static str) -> io::Error {
    io_err(io::ErrorKind::UnexpectedEof, msg)
}
pub fn timed_out(msg: &'static str) -> io::Error {
    io_err(io::ErrorKind::TimedOut, msg)
}

pub async fn run_cmd<I, S>(
    program: &str,
    args: I,
    timeout_secs: u64,
    label: &'static str,
) -> io::Result<Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true)
        .spawn()?;
    let group = ProcessGroup::of(&child);
    let output = tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output())
        .await
        .map_err(|_| timed_out(label))??;
    // The leader is reaped, so its group id may be handed out again.
    std::mem::forget(group);
    Ok(output)
}

/// A subprocess's group, killed when dropped. `ssh` starts further processes
/// of its own (a `ProxyJump` hop), which outlive their parent otherwise.
struct ProcessGroup(Option<Pid>);

impl ProcessGroup {
    fn of(child: &Child) -> Self {
        Self(
            child
                .id()
                .and_then(|id| i32::try_from(id).ok())
                .map(Pid::from_raw),
        )
    }
}

impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if let Some(group) = self.0
            && let Err(err) = killpg(group, Signal::SIGKILL)
            && err != Errno::ESRCH
        {
            warn!(%err, "cannot kill a timed out subprocess group");
        }
    }
}

pub async fn run_ssh(
    env: &BrokerEnv,
    route: &SshRoute,
    remote_cmd: String,
    label: &'static str,
) -> io::Result<Output> {
    let mut args = locked_ssh_args(env, route);
    args.push(remote_cmd);
    run_cmd("ssh", &args, 15, label).await
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    digest(&SHA256, bytes)
        .as_ref()
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Resolved SSH account target `(hostname, port, user)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolvedTarget {
    /// Lowercased, trailing-dot-stripped hostname from `ssh -G`.
    pub hostname: String,
    /// Resolved SSH TCP port.
    pub port: u16,
    /// Resolved SSH login user.
    pub user: String,
}

/// One network route denied under credential custody.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CustodyRoute {
    /// Hostname or canonical IP string.
    pub host: String,
    /// SSH TCP port.
    pub port: u16,
}

/// Serialized custody inventory returned to `policyd`.
#[derive(Debug, Clone, Serialize)]
pub struct CustodyInventoryWire<'a> {
    /// Paths denied for both filesystem and Unix-socket access.
    pub paths: Vec<Cow<'a, str>>,
    /// SSH configuration files denied for write access.
    pub configs: Vec<Cow<'a, str>>,
    /// Direct TCP routes to remote hosts and jump hosts denied unconditionally.
    pub routes: &'a BTreeSet<CustodyRoute>,
    /// OpenSSH SHA256 fingerprints of custody keys.
    pub keys: &'a BTreeSet<String>,
}

/// Complete resolved SSH inventory for one effective set of remote host names.
#[derive(Debug, Clone)]
pub struct Inventory {
    /// Paths hidden from sandboxes (private keys, pub/cert keys, agent sockets,
    /// `ControlMaster` sockets, Kerberos caches).
    pub paths: BTreeSet<PathBuf>,
    /// SSH configuration files and included files.
    pub configs: BTreeSet<PathBuf>,
    /// Network routes (`host`, `port`) for remote hosts and jump hosts.
    pub routes: BTreeSet<CustodyRoute>,
    /// OpenSSH SHA256 fingerprints of custody keys.
    pub keys: BTreeSet<String>,
    /// Map from resolved target account to all declared SSH aliases targeting
    /// it.
    pub targets: BTreeMap<ResolvedTarget, BTreeSet<String>>,
    /// Configuration of each declared alias.
    pub aliases: BTreeMap<String, AliasConfig>,
    /// Host SSH agent socket used by the SSH agent filter for non-custody keys.
    pub filter_agent: Option<String>,
}

fn expand_wire_paths(items: &BTreeSet<PathBuf>) -> Vec<Cow<'_, str>> {
    let mut out = BTreeSet::new();
    for item in items {
        out.insert(item.to_string_lossy());
        // Ignore symlink loops / non-existent targets gracefully.
        if let Ok(canon) = std::fs::canonicalize(item) {
            out.insert(Cow::Owned(
                canon
                    .into_os_string()
                    .into_string()
                    .unwrap_or_else(|raw| raw.to_string_lossy().into_owned()),
            ));
        }
    }
    out.into_iter().collect()
}

/// What the broker keeps about one declared alias.
#[derive(Debug, Clone)]
pub struct AliasConfig {
    /// See [`SshHostConfig::settings`].
    pub settings: String,
    /// See [`SshHostConfig::master`].
    pub master: String,
}

/// How to open SSH to a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshRoute {
    /// Alias named on the `ssh` command line.
    pub alias: String,
    /// Socket name under the masters directory. Aliases that differ in
    /// configuration never share a connection.
    pub master: String,
}

/// A declared remote host, as one caller reaches it.
pub struct Destination {
    /// Every declared alias of the account, the routed one first.
    pub aliases: Vec<String>,
    pub route: SshRoute,
}

impl Inventory {
    /// How to reach `target` for a caller who named `requested`: through that
    /// alias when it is declared for the account, else through any declared
    /// alias, provided they are all configured alike. `None` when `target` is
    /// not a declared remote host.
    ///
    /// # Errors
    /// Returns an error when the choice of alias would change the connection.
    pub fn destination(
        &self,
        target: &ResolvedTarget,
        requested: &str,
    ) -> io::Result<Option<Destination>> {
        let Some(declared) = self.targets.get(target) else {
            return Ok(None);
        };
        let host = requested
            .rsplit_once('@')
            .map_or(requested, |(_, host)| host);
        let alias = if let Some(alias) = declared.get(requested).or_else(|| declared.get(host)) {
            alias
        } else {
            let mut others = declared.iter();
            let Some(first) = others.next() else {
                return Ok(None);
            };
            let settings = &self.aliases[first].settings;
            if others.any(|other| self.aliases[other].settings != *settings) {
                return Err(denied(format!(
                    "SSH aliases {} reach this destination with different configurations; name \
                     one of them",
                    declared.iter().cloned().collect::<Vec<_>>().join(", ")
                )));
            }
            first
        };
        Ok(Some(self.through(declared, alias)))
    }

    /// The declared aliases that reach `target` and how to connect to it:
    /// through `current` while that alias still does. `None` once none does.
    #[must_use]
    pub fn reaching(&self, target: &ResolvedTarget, current: &str) -> Option<Destination> {
        let declared = self.targets.get(target)?;
        let alias = declared.get(current).or_else(|| declared.first())?;
        Some(self.through(declared, alias))
    }

    fn through(&self, declared: &BTreeSet<String>, alias: &str) -> Destination {
        Destination {
            aliases: declared.iter().cloned().collect(),
            route: SshRoute {
                alias: alias.to_owned(),
                master: self.aliases[alias].master.clone(),
            },
        }
    }

    /// Convert this inventory to the JSON payload expected by `policyd`.
    #[must_use]
    pub fn to_wire(&self) -> CustodyInventoryWire<'_> {
        CustodyInventoryWire {
            paths: expand_wire_paths(&self.paths),
            configs: expand_wire_paths(&self.configs),
            routes: &self.routes,
            keys: &self.keys,
        }
    }
}

/// Parsed output of `ssh -G -v`.
#[derive(Debug, Clone, Default)]
pub struct SshHostConfig {
    /// Resolved target `(hostname, port, user)`.
    pub target: ResolvedTarget,
    /// `identitiesonly` setting.
    pub identities_only: bool,
    /// Explicit `identityfile` paths.
    pub identity_files: Vec<String>,
    /// Optional `proxycommand` setting.
    pub proxy_command: Option<String>,
    /// Optional `certificatefile` setting.
    pub certificate_file: Option<String>,
    /// Optional `pkcs11provider` setting.
    pub pkcs11_provider: Option<String>,
    /// Optional `securitykeyprovider` setting.
    pub security_key_provider: Option<String>,
    /// Optional `identityagent` setting.
    pub identity_agent: Option<String>,
    /// Optional `controlpath` setting.
    pub control_path: Option<String>,
    /// Optional `proxyjump` setting.
    pub proxy_jump: Option<String>,
    /// Configuration files reported by `ssh -G -v` stderr.
    pub configs: Vec<String>,
    /// Every resolved option that aliases of one machine could differ in.
    pub settings: String,
    /// `ControlMaster` socket name of this exact configuration.
    pub master: String,
}

/// Environment paths used for SSH configuration resolution.
#[derive(Debug, Clone)]
pub struct BrokerEnv {
    /// Current user's home directory.
    pub home: PathBuf,
    /// Current user's passwd username.
    pub username: String,
    /// Current user's numeric UID.
    pub uid: u32,
    /// Runtime root directory `/run/user/$UID/agent-sandbox-ssh`.
    pub runtime_root: PathBuf,
    /// Directory for broker `ControlMaster` sockets (`<runtime_root>/masters`).
    pub masters_dir: PathBuf,
}

impl BrokerEnv {
    /// Detect the current user's environment from passwd and UID.
    ///
    /// # Errors
    /// Returns an error if the current user cannot be resolved.
    pub fn detect() -> io::Result<Self> {
        let uid = Uid::current();
        let user = User::from_uid(uid)
            .map_err(io::Error::from)?
            .ok_or_else(|| io::Error::other("current user missing from passwd"))?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or(user.dir);
        let runtime_root = PathBuf::from(format!("/run/user/{}/agent-sandbox-ssh", uid.as_raw()));
        Ok(Self {
            home,
            username: user.name,
            uid: uid.as_raw(),
            masters_dir: runtime_root.join("masters"),
            runtime_root,
        })
    }

    /// Path to `~/.ssh/config`.
    #[must_use]
    pub fn ssh_config(&self) -> PathBuf {
        self.home.join(".ssh/config")
    }

    /// Path passed to `ssh -F`: `~/.ssh/config` if it currently exists, else
    /// `/dev/null`. Evaluated dynamically on every call so newly created
    /// `~/.ssh/config` files take effect immediately.
    #[must_use]
    pub fn ssh_config_flag(&self) -> PathBuf {
        let cfg = self.ssh_config();
        if cfg.exists() {
            cfg
        } else {
            PathBuf::from("/dev/null")
        }
    }
}

fn expand_tokens(env: &BrokerEnv, value: &str) -> String {
    value
        .replace("%d", &env.home.to_string_lossy())
        .replace("%u", &env.username)
}

fn expand_tilde(env: &BrokerEnv, value: &str) -> PathBuf {
    value.strip_prefix("~/").map_or_else(
        || {
            if value == "~" {
                env.home.clone()
            } else {
                PathBuf::from(value)
            }
        },
        |rest| env.home.join(rest),
    )
}

/// Expand `~`, `%d`, and `%u` in an SSH path, rejecting remaining `%`/`$`
/// tokens.
///
/// # Errors
/// Returns an error if unsupported tokens remain or the path is not absolute.
pub fn expand_ssh_path(env: &BrokerEnv, value: &str) -> io::Result<PathBuf> {
    let expanded = expand_tokens(env, value);
    if expanded.contains(['%', '$']) {
        return Err(invalid_input(format!(
            "unsupported SSH path token in {value:?}"
        )));
    }
    let path = expand_tilde(env, &expanded);
    if !path.is_absolute() {
        return Err(invalid_input(format!(
            "absolute SSH path required: {value:?}"
        )));
    }
    Ok(path)
}

/// Expand a `ControlPath` value safely: if OpenSSH `%` tokens (such as `%C`,
/// `%r`, `%h`, `%p`, `%n`) are present, return the longest static parent
/// directory prefix so custody protects the control socket directory without
/// rejecting standard OpenSSH `ControlPath ~/.ssh/cm-%C` configs.
///
/// # Errors
/// Returns an error if the static prefix cannot be resolved to an absolute
/// directory outside `/`.
pub fn expand_control_path_dir(env: &BrokerEnv, value: &str) -> io::Result<PathBuf> {
    if let Ok(exact) = expand_ssh_path(env, value) {
        return Ok(exact);
    }
    let replaced = expand_tokens(env, value);
    let prefix = replaced.split(['%', '$']).next().unwrap_or_default();
    let expanded = expand_tilde(env, prefix);
    let dir = if prefix.ends_with('/') {
        expanded
    } else {
        expanded.parent().map_or_default(Path::to_path_buf)
    };
    if !dir.is_absolute() || dir == Path::new("/") {
        return Err(invalid_input(format!(
            "unsafe ControlPath directory for {value:?}"
        )));
    }
    Ok(dir)
}

/// Parse a `ProxyJump` hop into `(destination, optional_port)`.
/// Supports `host`, `user@host`, `host:2222`, `[2001:db8::1]:2222`,
/// `2001:db8::1`, and `ssh://user@host:2222`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpHop {
    /// Destination alias or `[user@]host`.
    pub destination: String,
    /// Optional explicit port override.
    pub port: Option<u16>,
}

/// Parse a single comma-delimited `ProxyJump` hop.
///
/// # Errors
/// Returns an error on malformed port numbers or empty hop names.
pub fn parse_jump_hop(raw: &str) -> io::Result<JumpHop> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(invalid_input("empty ProxyJump hop"));
    }
    let body = trimmed.strip_prefix("ssh://").unwrap_or(trimmed);
    let (user_prefix, host_part) = match body.split_once('@') {
        Some((user, rest)) => (Some(user), rest),
        None => (None, body),
    };
    let parse_port = |p: &str| {
        p.parse::<u16>()
            .map_err(|_| invalid_input("invalid ProxyJump port"))
    };
    let (host, port) = if let Some(after_open) = host_part.strip_prefix('[') {
        let (ipv6, rest) = after_open.split_once(']').ok_or_else(|| {
            invalid_input(format!("unclosed IPv6 bracket in ProxyJump hop: {raw}"))
        })?;
        let port = match rest {
            "" => None,
            r => Some(parse_port(r.strip_prefix(':').ok_or_else(|| {
                invalid_input(format!("invalid ProxyJump hop suffix: {raw}"))
            })?)?),
        };
        (ipv6, port)
    } else if host_part.matches(':').count() == 1 {
        let (h, p) = host_part.split_once(':').expect("single colon");
        (h, Some(parse_port(p)?))
    } else {
        (host_part, None)
    };
    if host.is_empty() {
        return Err(invalid_input(format!(
            "missing host in ProxyJump hop: {raw}"
        )));
    }
    Ok(JumpHop {
        destination: user_prefix.map_or_else(|| host.to_owned(), |u| format!("{u}@{host}")),
        port,
    })
}

/// Run `ssh -F <cfg> -G -v` to resolve one destination alias.
///
/// # Errors
/// Returns an error if `ssh -G` fails, times out, or produces invalid output.
pub async fn resolve_ssh_config(
    env: &BrokerEnv,
    alias: &str,
    port: Option<u16>,
) -> io::Result<SshHostConfig> {
    if !agent_sandbox_core::remote::valid_destination(alias) {
        return Err(invalid_input(format!("invalid SSH destination: {alias}")));
    }
    let mut args = vec![
        "-F".to_owned(),
        env.ssh_config_flag().to_string_lossy().into_owned(),
        "-G".to_owned(),
        "-v".to_owned(),
    ];
    if let Some(p) = port {
        args.extend(["-p".to_owned(), p.to_string()]);
    }
    args.extend(["--".to_owned(), alias.to_owned()]);

    let output = run_cmd("ssh", &args, 6, "ssh -G timed out").await?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ssh -G failed for {alias}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let mut cfg = SshHostConfig::default();
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let v = value.trim();
        let opt = |dst: &mut Option<String>| {
            if v != "none" {
                *dst = Some(v.to_owned());
            }
        };
        match key {
            "hostname" => cfg.target.hostname = v.trim_end_matches('.').to_ascii_lowercase(),
            "port" => cfg.target.port = v.parse::<u16>().unwrap_or(0),
            "user" => v.clone_into(&mut cfg.target.user),
            "identitiesonly" => cfg.identities_only = matches!(v, "yes" | "true"),
            "identityfile" => cfg.identity_files.push(v.to_owned()),
            "proxycommand" => opt(&mut cfg.proxy_command),
            "certificatefile" => opt(&mut cfg.certificate_file),
            "pkcs11provider" => opt(&mut cfg.pkcs11_provider),
            "securitykeyprovider" if v != "internal" => opt(&mut cfg.security_key_provider),
            "identityagent" => cfg.identity_agent = Some(v.to_owned()),
            "controlpath" => opt(&mut cfg.control_path),
            "proxyjump" => opt(&mut cfg.proxy_jump),
            _ => {}
        }
    }

    let marker = "Reading configuration data ";
    cfg.configs = String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter_map(|l| {
            l.find(marker)
                .map(|i| l[i + marker.len()..].trim().to_owned())
        })
        .collect();

    let mut settings = String::with_capacity(stdout.len());
    for line in stdout.lines() {
        // The alias itself, and the socket path the broker overrides.
        if line.starts_with("host ") || line.starts_with("controlpath ") {
            continue;
        }
        if !settings.is_empty() {
            settings.push('\n');
        }
        settings.push_str(line);
    }
    cfg.settings = settings;
    // As long as OpenSSH's `%C`, and like it short enough for a socket path.
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(alias.as_bytes());
    ctx.update(b"\n");
    ctx.update(stdout.as_bytes());
    let digest = ctx.finish();
    let mut master = String::with_capacity(40);
    for byte in &digest.as_ref()[..20] {
        use std::fmt::Write as _;
        let _ = write!(master, "{byte:02x}");
    }
    cfg.master = master;

    if cfg.target.hostname.is_empty() {
        return Err(io::Error::other("ssh -G missing hostname"));
    }
    if cfg.target.port == 0 {
        return Err(io::Error::other("ssh -G missing valid port"));
    }
    if cfg.target.user.is_empty() {
        return Err(io::Error::other("ssh -G missing user"));
    }
    Ok(cfg)
}

async fn fingerprint_identity_file(path: &Path) -> io::Result<String> {
    let args = [
        OsStr::new("-E"),
        OsStr::new("sha256"),
        OsStr::new("-lf"),
        path.as_os_str(),
    ];
    let output = run_cmd("ssh-keygen", args, 4, "ssh-keygen timed out").await?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "cannot fingerprint IdentityFile {}",
            path.display()
        )));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    let [line] = lines.as_slice() else {
        return Err(io::Error::other(format!(
            "unexpected ssh-keygen output for {}",
            path.display()
        )));
    };
    line.split_whitespace()
        .nth(1)
        .filter(|s| s.starts_with("SHA256:"))
        .map(ToOwned::to_owned)
        .ok_or_else(|| io::Error::other("missing SHA256 fingerprint from ssh-keygen"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp([u64; 7]);

impl Stamp {
    fn of(path: &Path) -> Option<Self> {
        let m = std::fs::metadata(path).ok()?;
        Some(Self([
            m.dev(),
            m.ino(),
            m.size(),
            m.mtime().cast_unsigned(),
            m.mtime_nsec().cast_unsigned(),
            m.ctime().cast_unsigned(),
            m.ctime_nsec().cast_unsigned(),
        ]))
    }
}

struct WatchedPath {
    path: PathBuf,
    stamp: Option<Stamp>,
}

struct CachedInventoryEntry {
    built_at: Instant,
    watched: Vec<WatchedPath>,
    inventory: Arc<Inventory>,
}

/// How long custody answers are reused while no configuration file changes, so
/// that DNS changes are picked up.
const CUSTODY_MAX_AGE: Duration = Duration::from_secs(10);

/// Cache of resolved [`Inventory`] sets keyed by sorted concrete destination
/// list, invalidated immediately when `~/.ssh` or any `Include`d file changes.
#[derive(Clone, Default)]
pub struct InventoryCache {
    inner: Arc<Mutex<HashMap<Vec<Cow<'static, str>>, CachedInventoryEntry>>>,
}

impl InventoryCache {
    /// Resolve (or return cached) inventory for the given remote host group
    /// strings.
    ///
    /// # Errors
    /// Returns an error if any declared remote host violates custody
    /// requirements (missing `IdentitiesOnly yes`, missing `IdentityFile`,
    /// unsupported `ProxyCommand` / `CertificateFile`, etc.).
    pub async fn resolve(
        &self,
        env: &BrokerEnv,
        groups: Vec<Cow<'_, str>>,
    ) -> io::Result<Arc<Inventory>> {
        self.resolve_within(env, groups, CUSTODY_MAX_AGE).await
    }

    /// Like [`Self::resolve`], rebuilding only once the declared hosts or an
    /// SSH configuration file changed. A running session asks this twice a
    /// second.
    pub async fn resolve_unchanged(
        &self,
        env: &BrokerEnv,
        groups: Vec<Cow<'_, str>>,
    ) -> io::Result<Arc<Inventory>> {
        self.resolve_within(env, groups, Duration::MAX).await
    }

    async fn resolve_within(
        &self,
        env: &BrokerEnv,
        mut groups: Vec<Cow<'_, str>>,
        max_age: Duration,
    ) -> io::Result<Arc<Inventory>> {
        groups.sort();
        groups.dedup();
        if let Some(e) = lock(&self.inner).get(&groups)
            && e.built_at.elapsed() < max_age
            && e.watched.iter().all(|w| Stamp::of(&w.path) == w.stamp)
        {
            return Ok(Arc::clone(&e.inventory));
        }

        let inventory = Arc::new(build_inventory(env, &groups).await?);
        let watched = inventory
            .configs
            .iter()
            .cloned()
            .chain([env.home.join(".ssh"), env.ssh_config()])
            .map(|path| WatchedPath {
                stamp: Stamp::of(&path),
                path,
            })
            .collect();
        let mut guard = lock(&self.inner);
        if guard.len() >= 32 {
            guard.clear();
        }
        let key = groups
            .into_iter()
            .map(|group| Cow::Owned(group.into_owned()))
            .collect();
        guard.insert(key, CachedInventoryEntry {
            built_at: Instant::now(),
            watched,
            inventory: Arc::clone(&inventory),
        });
        drop(guard);
        Ok(inventory)
    }
}

/// Build an [`Inventory`] by resolving every concrete remote host alias and its
/// `ProxyJump` chain.
///
/// # Errors
/// Returns an error when custody invariants cannot be established.
pub async fn build_inventory(env: &BrokerEnv, groups: &[Cow<'_, str>]) -> io::Result<Inventory> {
    let mut paths = BTreeSet::from([
        env.masters_dir.clone(),
        env.home.join(".krb5"),
        PathBuf::from(format!("/run/user/{}/krb5cc", env.uid)),
    ]);
    let mut configs = BTreeSet::from([env.ssh_config()]);
    let mut routes = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut targets: BTreeMap<ResolvedTarget, BTreeSet<String>> = BTreeMap::new();
    let mut aliases = BTreeMap::new();

    let env_agent = std::env::var("SSH_AUTH_SOCK")
        .ok()
        .filter(|s| !s.is_empty());
    if let Some(p) = env_agent
        .as_deref()
        .and_then(|s| expand_ssh_path(env, s).ok())
    {
        paths.insert(p);
    }

    // Track user agent separately from per-host custody IdentityAgents so
    // multiple hosts with different agents never clobber the filter's upstream.
    let mut filter_agent = env_agent;

    if let Ok(krb) = std::env::var("KRB5CCNAME") {
        let s = krb
            .strip_prefix("FILE:")
            .or_else(|| krb.strip_prefix("DIR:"))
            .unwrap_or(&krb);
        if s.starts_with('/') {
            paths.insert(PathBuf::from(s));
        }
    }

    struct PendingAlias {
        alias: String,
        port: Option<u16>,
        is_root: bool,
    }

    let mut stack: Vec<PendingAlias> = groups
        .iter()
        .flat_map(|g| g.split(' '))
        .filter(|a| !a.is_empty())
        .map(|a| PendingAlias {
            alias: a.to_owned(),
            port: None,
            is_root: true,
        })
        .collect();
    let mut visited = BTreeSet::new();
    while let Some(item) = stack.pop() {
        if visited.len() >= 256 {
            return Err(io::Error::other("too many SSH routes"));
        }
        // A declared host that is also a jump host must still be visited as a
        // declared one.
        if !visited.insert(format!("{}:{:?}:{}", item.alias, item.port, item.is_root)) {
            continue;
        }
        let cfg = resolve_ssh_config(env, &item.alias, item.port).await?;
        let fail = |msg: &str| io::Error::other(format!("{}: {msg}", item.alias));
        if !cfg.identities_only || cfg.identity_files.is_empty() {
            return Err(fail(
                "require IdentitiesOnly yes and an explicit IdentityFile",
            ));
        }
        if cfg.proxy_command.is_some()
            || cfg.certificate_file.is_some()
            || cfg.pkcs11_provider.is_some()
            || cfg.security_key_provider.is_some()
        {
            return Err(fail(
                "unsupported ProxyCommand, CertificateFile, PKCS11Provider, or SecurityKeyProvider",
            ));
        }
        configs.extend(
            cfg.configs
                .iter()
                .filter_map(|p| expand_ssh_path(env, p).ok()),
        );
        for id_value in &cfg.identity_files {
            let path = expand_ssh_path(env, id_value)?;
            let name = path.to_string_lossy();
            if name.ends_with("-cert.pub") {
                return Err(fail(&format!(
                    "certificate IdentityFile is unsupported: {}",
                    path.display()
                )));
            }
            let stripped = name.strip_suffix(".pub").map(Path::new);
            let base = stripped.unwrap_or(&path);
            paths.insert(PathBuf::from(format!("{}.pub", base.display())));
            paths.insert(PathBuf::from(format!("{}-cert.pub", base.display())));
            if let Some(stripped) = stripped {
                paths.insert(stripped.to_path_buf());
            }
            drop(name);
            keys.insert(fingerprint_identity_file(&path).await?);
            paths.insert(path);
        }

        if let Some(ref agent) = cfg.identity_agent
            && !matches!(agent.as_str(), "none" | "SSH_AUTH_SOCK" | "$SSH_AUTH_SOCK")
        {
            let agent_path = expand_ssh_path(env, agent)?;
            filter_agent.get_or_insert_with(|| agent_path.to_string_lossy().into_owned());
            paths.insert(agent_path);
        }
        if let Some(ref cp) = cfg.control_path {
            paths.insert(expand_control_path_dir(env, cp)?);
        }

        let port = cfg.target.port;
        let mut add_route = |host: String| {
            routes.insert(CustodyRoute { host, port });
        };
        add_route(cfg.target.hostname.clone());
        let alias_host = item
            .alias
            .rsplit('@')
            .next()
            .unwrap_or(&item.alias)
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !alias_host.is_empty() {
            add_route(alias_host);
        }

        // Resolve DNS best-effort: when offline or off VPN, keep hostname
        // custody denies rather than failing custody and bricking every
        // sandbox.
        match tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((cfg.target.hostname.as_str(), port)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                for addr in addrs {
                    add_route(canonicalize_ip(addr.ip()).to_string());
                }
            }
            other => warn!(
                host = %cfg.target.hostname,
                reason = ?other.err(),
                "DNS lookup unavailable while building SSH custody routes; keeping hostname deny"
            ),
        }

        if let Some(ref jump) = cfg.proxy_jump {
            for hop_raw in jump
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty() && *h != "none")
            {
                let hop = parse_jump_hop(hop_raw)?;
                stack.push(PendingAlias {
                    alias: hop.destination,
                    port: hop.port,
                    is_root: false,
                });
            }
        }
        if item.is_root {
            targets
                .entry(cfg.target)
                .or_default()
                .insert(item.alias.clone());
            aliases.insert(item.alias, AliasConfig {
                settings: cfg.settings,
                master: cfg.master,
            });
        }
    }

    Ok(Inventory {
        paths,
        configs,
        routes,
        keys,
        targets,
        aliases,
        filter_agent,
    })
}
