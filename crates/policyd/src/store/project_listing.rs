//! What a project policy file allows, as the user is shown it.
//!
//! Rules are grouped by kind, very broad ones first and marked, so that a
//! shortened group never hides one behind the count of the rest. Everything a
//! file wrote is made harmless to print.

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use agent_sandbox_core::{
    DbusBus, DbusRule, FileAccess, FilesystemRule, HttpRule, Policy, PolicyListing,
    PolicyListingGroup, PolicyListingKind, PolicyListingRule, ResourceKind, ResourceRule,
    SecretPartition, SecretRule, SudoRule, contains_glob_syntax, expand_policy_path,
    remote::{KeyUse, Operation, RemoteHost},
    render_argv,
};

/// Bytes of rule text shown per group. With JSON escaping the whole listing
/// stays within the dialog's request limit.
const MAX_GROUP_BYTES: usize = 4096;
/// Rules shown per group.
const MAX_GROUP_RULES: usize = 40;
/// Bytes of one rule shown.
const MAX_RULE_BYTES: usize = 200;

/// Programs that run whatever their arguments name.
const ANY_COMMAND_PROGRAMS: [&str; 10] = [
    "bash",
    "sh",
    "zsh",
    "fish",
    "nu",
    "env",
    "python",
    "python3",
    "nix",
    "systemd-run",
];

/// Bytes of a listed rule beyond its text, as JSON.
const RULE_OVERHEAD: usize = 64;

struct Line {
    access: String,
    target: String,
    host: Option<String>,
    broad: Option<&'static str>,
}

struct Places<'a> {
    home: Option<&'a Path>,
    root: &'a Path,
}

impl Places<'_> {
    /// Why a local path rule is very broad, if it is.
    fn broad_path(&self, rule: &Path) -> Option<&'static str> {
        let expanded = expand_policy_path(rule, self.home, Some(self.root));
        let mut base: PathBuf = expanded.components().collect();
        while base
            .file_name()
            .is_some_and(|name| name == "*" || name == "**")
        {
            base.pop();
        }
        if base.as_os_str().is_empty() || base == Path::new("/") {
            Some("the whole filesystem")
        } else if self.home.is_some_and(|home| home.starts_with(&base)) {
            Some("your whole home directory")
        } else {
            None
        }
    }
}

/// `text` with control, formatting and direction characters written out.
pub(super) fn harmless(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
        {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a host pattern matches any host, or any host of a top-level
/// domain.
fn broad_host(host: &str) -> Option<&'static str> {
    let rest = host.trim_matches(['*', '.', '[', ']']);
    if rest.is_empty() || host == "0.0.0.0/0" || host == "::/0" {
        Some("any host")
    } else if host.starts_with("*.") && !rest.contains('.') {
        Some("any host of a top-level domain")
    } else {
        None
    }
}

fn broad_url(url: &str) -> Option<&'static str> {
    let authority = url.split_once("://").map_or(url, |split| split.1);
    let authority = authority.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once(':')
        .map_or(authority, |split| split.0);
    broad_host(host)
}

fn broad_command(argv: &[String]) -> Option<&'static str> {
    let program = argv.first()?;
    let any_program = program.trim_matches(['*', '?', '/']).is_empty();
    let open_ended = argv.len() == 1
        || argv.iter().any(|arg| arg == "**")
        || argv
            .last()
            .is_some_and(|last| last.trim_matches('*').is_empty());
    let runs_anything = open_ended
        && Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| ANY_COMMAND_PROGRAMS.contains(&name));
    (any_program || runs_anything).then_some("any command as root")
}

fn line(access: impl Into<String>, target: String, broad: Option<&'static str>) -> Line {
    Line {
        access: access.into(),
        target,
        host: None,
        broad,
    }
}

const fn file_access(access: FileAccess) -> &'static str {
    match access {
        FileAccess::Read => "Read",
        FileAccess::Write => "Write",
        FileAccess::ReadWrite => "Read and write",
        FileAccess::Execute => "Run",
        FileAccess::All => "Full access",
    }
}

fn resource_line(places: &Places<'_>, rule: &ResourceRule) -> Line {
    let access = match rule.kind {
        ResourceKind::UnixSocket => "Connect".to_owned(),
        ResourceKind::Device => sentence(rule.access.as_str()),
    };
    line(
        access,
        rule.path.display().to_string(),
        places.broad_path(&rule.path),
    )
}

/// A policy keyword such as `open_read_write` as words.
fn sentence(keyword: &str) -> String {
    let mut words = keyword.replace('_', " ");
    if let Some(first) = words.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    words
}

fn sudo_line(rule: &SudoRule) -> Line {
    line("Run", render_argv(&rule.argv), broad_command(&rule.argv))
}

fn file_line(places: &Places<'_>, rule: &FilesystemRule) -> Line {
    line(
        file_access(rule.access),
        rule.path.display().to_string(),
        places.broad_path(&rule.path),
    )
}

fn secret_line(rule: &SecretRule) -> Line {
    let target = &rule.target;
    let owner = match target.partition {
        SecretPartition::Host => "Your secrets",
        SecretPartition::OwnPackage => "Its own secrets",
    };
    let mut text = format!("{owner} in collection {}", target.collection);
    if let Some(label) = &target.label {
        let _ = write!(text, ", label {label}");
    }
    for (key, value) in &target.attributes {
        let _ = write!(text, ", {key}={value}");
    }
    let every = target.partition == SecretPartition::Host
        && target.attributes.values().all(|value| value == "*")
        && target.label.as_deref().is_none_or(|label| label == "*");
    line(
        sentence(target.access.as_str()),
        text,
        every.then_some("every secret in this collection"),
    )
}

fn key_line(key: &KeyUse) -> Line {
    let access = key
        .namespace
        .as_deref()
        .map_or_else(|| "Log in".to_owned(), |ns| format!("Sign {ns} data"));
    line(access, format!("SSH key {}", key.fingerprint), None)
}

/// Remote paths name files of the destination, so `/` and `~` are its own.
fn broad_remote_path(path: &Path) -> Option<&'static str> {
    let text = path.to_string_lossy();
    match text.trim_end_matches(['*', '/']) {
        "" => Some("the whole remote filesystem"),
        "~" => Some("the whole remote home directory"),
        _ => None,
    }
}

fn remote_lines(entry: &str, host: &RemoteHost, lines: &mut Vec<Line>) {
    let any = entry.split(' ').find_map(broad_host);
    let mut push = |line: Line| {
        lines.push(Line {
            host: Some(entry.to_owned()),
            broad: line.broad.or(any),
            ..line
        });
    };
    let operations = match (
        !host.deny.contains(&Operation::Exec),
        !host.deny.contains(&Operation::Sftp),
    ) {
        (true, true) => Some("Commands and file transfer"),
        (true, false) => Some("Commands"),
        (false, true) => Some("File transfer"),
        (false, false) => None,
    };
    // A glob entry admits no destination of its own.
    if let Some(operations) = operations
        && !contains_glob_syntax(entry)
    {
        push(line("Connect", operations.to_owned(), None));
    }
    if let Some(workspace) = &host.workspace {
        push(line(
            "Use as ./",
            workspace.display().to_string(),
            broad_remote_path(workspace),
        ));
    }
    for rule in &host.filesystem.allow {
        push(line(
            file_access(rule.access),
            rule.path.display().to_string(),
            broad_remote_path(&rule.path),
        ));
    }
    for rule in &host.resources.allow {
        push(line(
            sentence(rule.access.as_str()),
            rule.path.display().to_string(),
            broad_remote_path(&rule.path),
        ));
    }
    for rule in &host.network.direct.allow {
        push(line(
            "Connect",
            format!("{}:{}", rule.host, rule.port),
            broad_host(&rule.host),
        ));
    }
    for rule in &host.network.http.allow {
        push(http_line(rule));
    }
}

/// An HTTP rule with its port, which the file may give apart from the URL.
fn http_line(rule: &HttpRule) -> Line {
    let url = rule
        .target()
        .map_or_else(|_| rule.url.clone(), |target| target.url.to_string());
    let broad = broad_url(&url);
    let methods = if rule.methods.is_empty() {
        "Any method".to_owned()
    } else {
        rule.methods.join(", ")
    };
    line(methods, url, broad)
}

fn dbus_line(rule: &DbusRule) -> Line {
    let target = &rule.target;
    let bus = match target.bus {
        DbusBus::Session => "Session bus",
        DbusBus::System => "System bus",
    };
    let broad = target.destination.trim_matches(['*', '.']).is_empty();
    line(
        bus,
        format!(
            "{} {} {}.{}",
            target.destination, target.object_path, target.interface, target.member
        ),
        broad.then_some("any service"),
    )
}

/// `text` made harmless and, past [`MAX_RULE_BYTES`], cut with a count.
fn shown(text: &str) -> String {
    let mut text = harmless(text);
    if text.len() > MAX_RULE_BYTES {
        let end = text.floor_char_boundary(MAX_RULE_BYTES);
        let cut = text.len() - end;
        text.truncate(end);
        let _ = write!(text, "\u{2026} ({cut} more bytes)");
    }
    text
}

fn group(
    kind: PolicyListingKind,
    title: &str,
    note: Option<&str>,
    mut lines: Vec<Line>,
) -> Option<PolicyListingGroup> {
    if lines.is_empty() {
        return None;
    }
    lines.sort_by_key(|line| line.broad.is_none());

    let mut used = 0;
    let mut rules = Vec::new();
    for line in &lines {
        let rule = PolicyListingRule {
            access: shown(&line.access),
            target: shown(&line.target),
            host: line.host.as_deref().map(shown),
            reach: line.broad.map(str::to_owned),
        };
        used += RULE_OVERHEAD
            + rule.access.len()
            + rule.target.len()
            + rule.host.as_ref().map_or(0, String::len);
        if rules.len() == MAX_GROUP_RULES || used > MAX_GROUP_BYTES {
            break;
        }
        rules.push(rule);
    }
    let rest = &lines[rules.len()..];
    Some(PolicyListingGroup {
        kind,
        title: title.to_owned(),
        note: note.map(str::to_owned),
        omitted: rest.len(),
        omitted_broad: rest.iter().filter(|line| line.broad.is_some()).count(),
        rules,
    })
}

/// What `policy`, as written in the file, allows in the project at `root`.
pub(super) fn listing(policy: &Policy, home: Option<&Path>, root: &Path) -> PolicyListing {
    let places = Places { home, root };
    let mut remote: Vec<Line> = policy.ssh_keys.allow.iter().map(key_line).collect();
    for (entry, host) in &policy.remote_hosts {
        remote_lines(entry, host, &mut remote);
    }
    let network = &policy.network;

    let groups = [
        group(
            PolicyListingKind::Sudo,
            "Commands as root",
            Some("With sudo"),
            policy.sudo.allow.iter().map(sudo_line).collect(),
        ),
        group(
            PolicyListingKind::Files,
            "Files",
            None,
            policy
                .filesystem
                .allow
                .iter()
                .map(|rule| file_line(&places, rule))
                .collect(),
        ),
        group(
            PolicyListingKind::Resources,
            "Sockets and devices",
            None,
            policy
                .resources
                .allow
                .iter()
                .map(|rule| resource_line(&places, rule))
                .collect(),
        ),
        group(
            PolicyListingKind::Network,
            "Network",
            None,
            network
                .direct
                .allow
                .iter()
                .map(|rule| {
                    line(
                        "Connect",
                        format!("{}:{}", rule.host, rule.port),
                        broad_host(&rule.host),
                    )
                })
                .chain(network.http.allow.iter().map(http_line))
                .collect(),
        ),
        group(
            PolicyListingKind::Services,
            "D-Bus and secrets",
            None,
            policy
                .dbus
                .allow
                .iter()
                .map(dbus_line)
                .chain(policy.secrets.allow.iter().map(secret_line))
                .collect(),
        ),
        group(PolicyListingKind::Remote, "Remote hosts", None, remote),
    ];

    PolicyListing {
        groups: groups.into_iter().flatten().collect(),
    }
}
