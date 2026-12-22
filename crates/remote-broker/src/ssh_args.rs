//! SSH CLI argument classification, strict option allowlist for remote hosts,
//! and locked-down host OpenSSH command construction.

use std::{
    ffi::{OsStr, OsString},
    io,
    os::unix::ffi::OsStrExt,
};

use agent_sandbox_core::remote::Operation;

use crate::inventory::{BrokerEnv, SshRoute, invalid_input};

/// Leniently extracted SSH destination before strict option validation, so
/// non-custody local SSH calls (`ssh devbox`, `ssh -t`, `ssh -L`, `scp -P`)
/// fall through to local OpenSSH inside the sandbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedDestination {
    /// Destination `[user@]host` (normalized from `ssh://` if needed).
    pub destination: String,
    /// Optional explicit port (`-p` or `-oPort=`).
    pub port: Option<u16>,
}

/// Strictly validated remote host invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRemoteCommand {
    /// Target destination `[user@]host`.
    pub destination: String,
    /// Optional explicit port override.
    pub port: Option<u16>,
    /// Operation kind (`Exec` or `Sftp`).
    pub operation: Operation,
    /// Remote shell command bytes (empty for SFTP).
    pub command: Vec<u8>,
}

/// OpenSSH single-letter flags that take a separate argument value.
fn takes_value(flag: u8) -> bool {
    b"BbcDEeFIiJLlmOoPpQRSWw".contains(&flag)
}

const ALLOWED_SSH_OPTIONS: &str = "\
batchmode=yes forwardagent=no forwardx11=no forwardx11trusted=no permitlocalcommand=no \
                                   clearallforwardings=yes requesttty=no remotecommand=none \
                                   sendenv=git_protocol controlmaster=no controlpath=none \
                                   serveraliveinterval=0";

const LOCKED_SSH_BASE: &str =
    "\
-T -oBatchMode=yes -oClearAllForwardings=yes -oForwardAgent=no -oForwardX11=no \
     -oForwardX11Trusted=no -oPermitLocalCommand=no -oRemoteCommand=none -oRequestTTY=no \
     -oStrictHostKeyChecking=yes -oPasswordAuthentication=no -oKbdInteractiveAuthentication=no \
     -oKnownHostsCommand=none -oTunnel=no -oPKCS11Provider=none -oSecurityKeyProvider=none \
     -oProxyUseFdpass=no -oControlMaster=auto -oControlPersist=10m";

fn normalize_ssh_uri(raw: &str) -> ExtractedDestination {
    if let Some(rest) = raw.strip_prefix("ssh://")
        && let Ok(hop) = crate::inventory::parse_jump_hop(rest.split('/').next().unwrap_or(rest))
    {
        return ExtractedDestination {
            destination: hop.destination,
            port: hop.port,
        };
    }
    ExtractedDestination {
        destination: raw.to_owned(),
        port: None,
    }
}

/// What OpenSSH's option loop makes of an `ssh` argument list.
struct ParsedOptions<'a> {
    destination: String,
    port: Option<u16>,
    subsystem: bool,
    /// The remote command.
    rest: &'a [OsString],
}

/// Settings a command line may give more than once. As in OpenSSH, the first
/// one wins, wherever it comes from.
#[derive(Default)]
struct Login {
    user: Option<String>,
    port: Option<u16>,
    subsystem: bool,
}

/// One pass of OpenSSH's `getopt` loop: consume options up to the first
/// operand or `--`, returning whether `--` ended them. `strict_cfg` enforces
/// the remote host allowlist; without it unknown options are skipped.
fn parse_option_run(
    args: &mut &[OsString],
    strict_cfg: Option<&str>,
    login: &mut Login,
) -> io::Result<bool> {
    while let Some((arg, rest)) = args.split_first() {
        let bytes = arg.as_bytes();
        if bytes == b"--" {
            *args = rest;
            return Ok(true);
        }
        let Some(flags) = bytes.strip_prefix(b"-") else {
            break;
        };
        if flags.is_empty() {
            break;
        }
        *args = rest;
        for (idx, &flag) in flags.iter().enumerate() {
            if strict_cfg.is_some() {
                match flag {
                    b'T' | b'q' | b'x' | b'a' | b'v' | b'C' => continue,
                    b's' => {
                        login.subsystem = true;
                        continue;
                    }
                    b'p' | b'l' | b'F' | b'o' => {}
                    _ => {
                        return Err(invalid_input(format!(
                            "unsupported SSH option: -{}",
                            flag.escape_ascii()
                        )));
                    }
                }
            } else if !takes_value(flag) {
                continue;
            }
            let inline = &flags[idx + 1..];
            let value = if inline.is_empty() {
                let (value, rest) = args
                    .split_first()
                    .ok_or_else(|| invalid_input("missing SSH option value"))?;
                *args = rest;
                value.as_os_str()
            } else {
                OsStr::from_bytes(inline)
            };
            apply_flag_value(flag, value, strict_cfg, login)?;
            break;
        }
    }
    Ok(false)
}

fn apply_flag_value(
    flag: u8,
    value: &OsStr,
    strict_cfg: Option<&str>,
    login: &mut Login,
) -> io::Result<()> {
    if !matches!(flag, b'p' | b'l' | b'F' | b'o') {
        return Ok(());
    }
    let Some(value) = value.to_str() else {
        return Err(invalid_input("SSH option value is not valid UTF-8"));
    };
    let strict = strict_cfg.is_some();
    let set_port = |raw: &str, login: &mut Login| -> io::Result<()> {
        let port = if strict {
            Some(parse_nonzero_port(raw)?)
        } else {
            raw.parse().ok()
        };
        login.port = login.port.or(port);
        Ok(())
    };
    let set_user = |user: &str, login: &mut Login| -> io::Result<()> {
        if strict && user.is_empty() {
            return Err(invalid_input("empty SSH login user"));
        }
        login.user.get_or_insert_with(|| user.to_owned());
        Ok(())
    };
    match flag {
        b'p' => set_port(value, login),
        b'l' => set_user(value, login),
        b'F' => {
            if strict_cfg.is_some_and(|cfg| value != cfg && value != "~/.ssh/config") {
                return Err(invalid_input(format!("unsupported SSH option: -F {value}")));
            }
            Ok(())
        }
        _ => {
            let SshOption {
                name: key,
                value: setting,
            } = SshOption::parse(value);
            if key.eq_ignore_ascii_case("port") {
                set_port(setting, login)
            } else if key.eq_ignore_ascii_case("user") {
                set_user(setting, login)
            } else if strict && !allowed_option(key, setting) {
                Err(invalid_input(format!("unsupported SSH option: -o {value}")))
            } else {
                Ok(())
            }
        }
    }
}

/// An `-o` argument, written `Name=value` or `Name value`.
struct SshOption<'a> {
    name: &'a str,
    value: &'a str,
}

impl<'a> SshOption<'a> {
    fn parse(raw: &'a str) -> Self {
        let raw = raw.trim();
        let end = raw
            .find(|ch: char| ch == '=' || ch.is_ascii_whitespace())
            .unwrap_or(raw.len());
        let rest = raw[end..].trim_start();
        Self {
            name: &raw[..end],
            value: rest.strip_prefix('=').unwrap_or(rest).trim_start(),
        }
    }
}

/// Whether a remote host invocation may set `key`. The allowed values are
/// keywords, which OpenSSH reads in any case.
fn allowed_option(key: &str, value: &str) -> bool {
    ALLOWED_SSH_OPTIONS.split(' ').any(|allowed| {
        allowed.split_once('=').is_some_and(|(name, setting)| {
            key.eq_ignore_ascii_case(name) && value.eq_ignore_ascii_case(setting)
        })
    })
}

fn parse_nonzero_port(raw: &str) -> io::Result<u16> {
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| invalid_input("invalid port"))
}

/// Parse an `ssh` command line as OpenSSH does: options, the destination, then
/// options again unless `--` had ended them, then the command.
fn parse_ssh_options<'a>(
    args: &'a [OsString],
    strict_cfg: Option<&str>,
) -> io::Result<ParsedOptions<'a>> {
    let mut rest = args;
    let mut login = Login::default();
    let terminated = parse_option_run(&mut rest, strict_cfg, &mut login)?;
    let (raw, after) = rest
        .split_first()
        .ok_or_else(|| invalid_input("missing SSH destination"))?;
    rest = after;
    let raw = raw
        .to_str()
        .ok_or_else(|| invalid_input("SSH destination is not valid UTF-8"))?;
    let normalized = normalize_ssh_uri(raw);
    let (uri_user, host) = match normalized.destination.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, normalized.destination.as_str()),
    };
    if let Some(user) = uri_user {
        login.user.get_or_insert_with(|| user.to_owned());
    }
    login.port = login.port.or(normalized.port);
    if !terminated {
        parse_option_run(&mut rest, strict_cfg, &mut login)?;
    }
    Ok(ParsedOptions {
        destination: login
            .user
            .map_or_else(|| host.to_owned(), |user| format!("{user}@{host}")),
        port: login.port,
        subsystem: login.subsystem,
        rest,
    })
}

/// Leniently extract destination + port from `ssh` argv so we can resolve
/// whether the call targets a custody remote host BEFORE enforcing strict
/// remote-host option restrictions.
#[must_use]
pub fn extract_destination(args: &[OsString]) -> Option<ExtractedDestination> {
    let opts = parse_ssh_options(args, None).ok()?;
    Some(ExtractedDestination {
        destination: opts.destination,
        port: opts.port,
    })
}

/// Strictly validate `ssh` argv for a confirmed custody remote host.
///
/// # Errors
/// Returns an error naming any disallowed SSH option, invalid port/destination,
/// or interactive login attempt.
pub fn parse_remote_args(env: &BrokerEnv, args: &[OsString]) -> io::Result<ParsedRemoteCommand> {
    let cfg_str = env.ssh_config().to_string_lossy().into_owned();
    let opts = parse_ssh_options(args, Some(&cfg_str))?;
    if !agent_sandbox_core::remote::valid_destination(&opts.destination) {
        return Err(invalid_input("invalid destination"));
    }
    let joined = opts.rest.join(OsStr::new(" ")).into_encoded_bytes();
    let (operation, command) = if opts.subsystem {
        if joined != b"sftp" {
            return Err(invalid_input("only SFTP is supported"));
        }
        (Operation::Sftp, Vec::new())
    } else if joined.trim_ascii().is_empty() {
        return Err(invalid_input("interactive SSH is not supported"));
    } else {
        (Operation::Exec, joined)
    };
    Ok(ParsedRemoteCommand {
        destination: opts.destination,
        port: opts.port,
        operation,
        command,
    })
}

/// Build locked-down host OpenSSH arguments for connecting over `route`.
#[must_use]
pub fn locked_ssh_args(env: &BrokerEnv, route: &SshRoute) -> Vec<String> {
    let mut args = vec!["-F".into(), env.ssh_config_flag().to_string_lossy().into()];
    args.extend(LOCKED_SSH_BASE.split(' ').map(ToOwned::to_owned));
    args.push(format!(
        "-oControlPath={}/{}",
        env.masters_dir.display(),
        route.master
    ));
    args.push("--".into());
    args.push(route.alias.clone());
    args
}
