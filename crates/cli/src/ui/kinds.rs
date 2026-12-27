//! Per-kind prompt builders turning a [`UiPush`] into a [`Prompt`].

use std::{
    borrow::Cow,
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, DbusRule, DbusTarget, DeviceAccess, FileAccess, FilesystemRule,
    FlowProtocol, HttpMethodMatcher, HttpRequest, HttpRuleTarget, HttpUrl, PolicyListing,
    RESERVED_SECRET_ATTRIBUTE_PREFIX, ResourceAccess, ResourceKind, ResourceRule, SandboxPaths,
    SecretAccess, SecretOperation, SecretPartition, SecretRequest, SecretTarget, SocketAccess,
    SudoRule, UiPush, host_pattern_matches,
    hosts::{is_displayable_hostname, sanitize_aliases},
    is_ip_literal, normalize_dns_name, parse_argv,
    remote::{Access, EgressRule, RemoteRequest, accepts_entry},
    render_argv, scheme_for,
};

use super::{
    bus_name, dbus_fd_display, message_kind_name,
    prompt::{
        ApprovalFormContext, ApprovalFormField, ApprovalFormOption, ApprovalFormPresentation,
        ApprovalFormResult, ClientContext, Origin, Prompt, PromptAction, choice_field,
        comment_field, format_secret_attributes, review_form, suggest_project_rule_path,
        target_prompt, text_field, trimmed, valid_rule_path,
    },
    signature_display,
};

const DBUS_TEXT_FIELDS: [[&str; 3]; 7] = [
    ["bus", "Bus", "bus"],
    ["destination", "Destination", "destination"],
    ["object_path", "Object path", "object path"],
    ["interface", "Interface", "interface"],
    ["member", "Member", "member"],
    ["message_kind", "Message kind", "message kind"],
    ["signature", "Signature", "signature"],
];

const DBUS_ARG_FIELDS: [[&str; 2]; 2] =
    [["argument_1", "Argument 1"], ["argument_2", "Argument 2"]];

struct SecretAccessSpec {
    access: SecretAccess,
    value: &'static str,
    label: &'static str,
}

const fn sa(access: SecretAccess, value: &'static str, label: &'static str) -> SecretAccessSpec {
    SecretAccessSpec {
        access,
        value,
        label,
    }
}

const SECRET_ACCESSES: [SecretAccessSpec; 5] = [
    sa(SecretAccess::Read, "read", "Read only"),
    sa(SecretAccess::Write, "write", "Write only"),
    sa(SecretAccess::ReadWrite, "read_write", "Read & write"),
    sa(SecretAccess::Delete, "delete", "Delete only"),
    sa(SecretAccess::All, "all", "All (read, write, delete)"),
];

/// The origin of a push, its missing paths filled from the client's.
fn origin<'a>(
    client: &SandboxPaths,
    id: String,
    sandbox_session_id: Option<Cow<'a, str>>,
    cwd: Option<Cow<'_, Path>>,
    home: Option<Cow<'_, Path>>,
    project_root: Option<Cow<'_, Path>>,
    package: Option<Cow<'_, str>>,
) -> Origin<'a> {
    Origin {
        id,
        sandbox_session_id,
        package: package.map(Cow::into_owned),
        paths: SandboxPaths::from_wire(
            cwd.map(Cow::into_owned).or_else(|| client.cwd_path()),
            home.map(Cow::into_owned).or_else(|| client.home_path()),
            project_root
                .map(Cow::into_owned)
                .or_else(|| client.project_root_path()),
        ),
    }
}

/// Build the prompt for `push` as seen by `client`.
pub fn prompt_for<'a>(client: &ClientContext<'a>, push: UiPush<'static>) -> Option<Prompt<'a>> {
    let s = client.session_id;
    let mk = |id: Cow<'static, str>, ss, cwd, home, pr, pkg| {
        origin(client.paths, id.into_owned(), ss, cwd, home, pr, pkg)
    };
    let own = |id, cwd, home, pr, pkg| {
        mk(
            id,
            client.sandbox_session_id.map(Cow::Borrowed),
            cwd,
            home,
            pr,
            pkg,
        )
    };
    macro_rules! dispatch {
        ($p:expr, { $($pat:pat => $body:expr,)+ }) => { match $p { $($pat => Some($body),)+ UiPush::PendingWithdrawn { .. } => None } };
    }
    dispatch!(push, {
        UiPush::ProjectPolicyRequest { id, path, listing, cwd, home, project_root, sandbox_session_id, package } => project_policy_prompt(s, mk(id, sandbox_session_id, cwd, home, project_root, package), &path, listing.into_owned()),
        UiPush::RemoteRequest { id, request, entries, ctx, package } => remote_prompt(s, mk(id, ctx.sandbox_session_id, ctx.cwd, ctx.home, ctx.project_root, package), request.into_owned(), entries.into_owned()),
        UiPush::NetworkRequest { id, host, port, scheme, url, aliases, cwd, home, project_root, package } => network_prompt(s, own(id, cwd, home, project_root, package), NetworkDestination {
            host: host.map(Cow::into_owned),
            port,
            scheme: scheme.as_deref(),
            url: url.map(Cow::into_owned),
            aliases: sanitize_aliases(aliases.into_owned()),
        }),
        UiPush::HttpRequest { id, request, cwd, home, project_root, sandbox_session_id, package } => http_prompt(s, origin(client.paths, id.to_string(), sandbox_session_id, cwd, home, project_root, package), Arc::new(request.into_owned())),
        UiPush::ElevationRequest { id, argv, cwd, home, project_root, package } => elevation_prompt(s, own(id, cwd, home, project_root, package), argv.map_or_else(Vec::new, Cow::into_owned)),
        UiPush::FilesystemRequest { id, path, access, cwd, home, project_root, package } => filesystem_prompt(s, own(id, cwd, home, project_root, package), path.into_owned(), access),
        UiPush::ResourceRequest { id, kind, path, access, cwd, home, project_root, package } => resource_prompt(s, own(id, cwd, home, project_root, package), kind, path.into_owned(), access),
        UiPush::DbusRequest { id, target, cwd, home, project_root, sandbox_session_id, package } => dbus_prompt(s, mk(id, sandbox_session_id, cwd, home, project_root, package), target.into_owned()),
        UiPush::SecretRequest { id, request, cwd, home, project_root, sandbox_session_id, package } => secret_prompt(s, mk(id, sandbox_session_id, cwd, home, project_root, package), request.into_owned()),
    })
}

/// Allow or refuse a project policy file: no scope and no rule to edit.
fn project_policy_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    path: &Path,
    listing: PolicyListing,
) -> Prompt<'a> {
    // The path comes from the project: no control character reaches the screen.
    let path = path.display().to_string().replace(char::is_control, "?");
    let mut presentation = ApprovalFormPresentation::new("Use this project\u{2019}s policy?", path);
    presentation.details.push(detail(
        "Once allowed",
        "Later edits apply without asking, except new sudo rules. Deny rules always apply."
            .to_owned(),
    ));
    presentation.listing = Some(listing);
    let mut review = review_form(&origin, session, presentation, Vec::new());
    review.scopes = vec![ApprovalScope::Once];
    Prompt {
        origin,
        review,
        parse_target: Box::new(|_| None),
    }
}

fn elevation_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    argv: Vec<String>,
) -> Prompt<'a> {
    let subject = if argv.is_empty() {
        "sudo".into()
    } else {
        format!("sudo {}", render_argv(&argv))
    };
    let presentation =
        ApprovalFormPresentation::new("Run this command with elevated privileges?", subject);
    target_prompt(
        origin,
        session,
        presentation,
        "Command or pattern",
        // Escaped, so that only what the user types is a wildcard.
        render_argv(&SudoRule::literal_argv(&argv)),
        move |res| {
            let mut parsed = parse_argv(res.values.get("target")?)?;
            // A typed `sudo` in front names no part of the command.
            if parsed.first().is_some_and(|arg| arg == "sudo")
                && argv.first().is_none_or(|program| program != "sudo")
            {
                parsed.remove(0);
            }
            if parsed.is_empty() || parsed.iter().any(|t| t.contains('\0')) {
                return None;
            }
            let covered = if res.action == Some(PromptAction::Deny) {
                SudoRule::argv_denies(&parsed, &argv)
            } else {
                SudoRule::argv_allows(&parsed, &argv)
            };
            covered.then_some(ApprovalTarget::SudoCommand { argv: parsed })
        },
    )
}

fn filesystem_presentation(
    access: FileAccess,
    subject: impl Into<String>,
) -> ApprovalFormPresentation {
    let heading = match access {
        FileAccess::Read => "Read this file?",
        FileAccess::Write => "Write to this file?",
        FileAccess::ReadWrite => "Read and write this file?",
        FileAccess::Execute => "Execute this file?",
        FileAccess::All => "Allow full access to this file?",
    };
    ApprovalFormPresentation::new(heading, subject)
}

fn filesystem_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    path: PathBuf,
    access: FileAccess,
) -> Prompt<'a> {
    let default = suggest_project_rule_path(&path, origin.paths.project_root());
    let root = origin.paths.project_root_path();
    let pres = filesystem_presentation(access, &default);
    target_prompt(
        origin,
        session,
        pres,
        "Path or pattern",
        default,
        move |res| {
            let rule_path = valid_rule_path(res.values.remove("target")?)?;
            let rule = FilesystemRule::new(rule_path, FileAccess::Read, "");
            rule.path_matches(&path, root.as_deref())
                .then_some(ApprovalTarget::FilesystemPath { path: rule.path })
        },
    )
}

fn resource_presentation(
    access: ResourceAccess,
    kind: ResourceKind,
    subject: String,
) -> ApprovalFormPresentation {
    let label = match kind {
        ResourceKind::UnixSocket => "Unix socket",
        ResourceKind::Device => "device",
    };
    let verb = match access {
        ResourceAccess::Socket(SocketAccess::Connect) => "Connect to",
        ResourceAccess::Socket(SocketAccess::Send) => "Send data to",
        ResourceAccess::Socket(SocketAccess::All) => "Connect to and send data to",
        ResourceAccess::Device(DeviceAccess::Read) => "Read from",
        ResourceAccess::Device(DeviceAccess::Write) => "Write to",
        ResourceAccess::Device(DeviceAccess::ReadWrite) => "Read and write",
    };
    ApprovalFormPresentation::new(format!("{verb} this {label}?"), subject)
}

fn resource_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    kind: ResourceKind,
    path: PathBuf,
    access: ResourceAccess,
) -> Prompt<'a> {
    let display = suggest_project_rule_path(&path, origin.paths.project_root());
    let root = origin.paths.project_root_path();
    let pres = resource_presentation(access, kind, display.clone());
    target_prompt(
        origin,
        session,
        pres,
        "Path or pattern",
        display,
        move |res| {
            let rule_path = valid_rule_path(res.values.remove("target")?)?;
            let rule = ResourceRule::new(
                kind,
                rule_path,
                ResourceAccess::Socket(SocketAccess::Connect),
                "",
            );
            rule.path_matches(&path, root.as_deref())
                .then_some(ApprovalTarget::ResourcePath {
                    resource_kind: kind,
                    path: rule.path,
                })
        },
    )
}

fn http_presentation(request: &HttpRequest) -> ApprovalFormPresentation {
    ApprovalFormPresentation::new(
        format!("Allow this {} request?", request.method.as_str()),
        request.url.to_string(),
    )
}

fn opt(value: &str, label: impl Into<String>) -> ApprovalFormOption {
    ApprovalFormOption {
        value: value.into(),
        label: label.into(),
    }
}

fn http_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    request: Arc<HttpRequest>,
) -> Prompt<'a> {
    let methods = choice_field("method", "Methods", "exact", vec![
        opt("exact", format!("{} only", request.method.as_str())),
        opt("all", "All methods"),
    ]);
    let fields = vec![
        methods,
        text_field("url", "URL", request.url.to_string()),
        comment_field(),
    ];
    let review = review_form(&origin, session, http_presentation(&request), fields);
    Prompt {
        origin,
        review,
        parse_target: Box::new(move |res| {
            let matcher = match res.values.get("method")?.as_str() {
                "exact" => HttpMethodMatcher::Exact(request.method.clone()),
                "all" => HttpMethodMatcher::All,
                _ => return None,
            };
            let url = HttpUrl::parse_pattern(res.values.get("url")?).ok()?;
            let target = HttpRuleTarget::new(matcher, url).ok()?;
            target
                .url
                .covers(&request.url)
                .then_some(ApprovalTarget::Http { target })
        }),
    }
}

/// The destination a network prompt asks about.
struct NetworkDestination<'p> {
    host: Option<String>,
    port: Option<u16>,
    scheme: Option<&'p str>,
    url: Option<String>,
    aliases: Vec<String>,
}

fn network_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    destination: NetworkDestination<'_>,
) -> Prompt<'a> {
    let NetworkDestination {
        host,
        port,
        scheme,
        url,
        aliases,
    } = destination;
    let host = host.unwrap_or_default();
    let port = port.unwrap_or(0);
    let transport = scheme.unwrap_or("https");
    let disp_scheme = match transport {
        "udp" => "udp",
        "tcp" => scheme_for(FlowProtocol::Tcp, port),
        "http3" => match scheme_for(FlowProtocol::Udp, port) {
            "http3" => "https",
            other => other,
        },
        other => other,
    };

    let shown_host = if is_ip_literal(&host) || is_displayable_hostname(&host) {
        host.as_str()
    } else {
        ""
    };
    let mut rendered = format_network_destination(shown_host, port, disp_scheme, url, &aliases);
    if transport == "http3" && port == 443 {
        rendered.push_str(" (HTTP/3 over QUIC)");
    }
    if let Some(at) = rendered.find(['?', '#']) {
        rendered.truncate(at);
    }
    let pres = ApprovalFormPresentation::new("Allow this network connection?", rendered);
    target_prompt(
        origin,
        session,
        pres,
        "Host rule",
        host.clone(),
        move |res| {
            let value = trimmed(res.values.remove("target")?);
            let parsed = if is_ip_literal(&value)
                || (agent_sandbox_core::contains_glob_syntax(&value)
                    && agent_sandbox_core::remote::valid_endpoint(&value))
            {
                value
            } else {
                normalize_dns_name(&value).ok()?
            };
            host_pattern_matches(&parsed, &host)
                .then_some(ApprovalTarget::NetworkHost { host: parsed })
        },
    )
}

fn format_network_destination(
    host: &str,
    port: u16,
    scheme: &str,
    fallback_url: Option<String>,
    aliases: &[String],
) -> String {
    let dest_ip: Option<IpAddr> = fallback_url.as_deref().and_then(|u| {
        u.split_once("://")?
            .1
            .split(['/', '?', '#'])
            .next()?
            .parse::<SocketAddr>()
            .ok()
            .map(|a| a.ip())
    });
    let base = if host.trim().is_empty() {
        fallback_url.unwrap_or_else(|| format!("{scheme}://{host}:{port}"))
    } else {
        format!("{scheme}://{host}:{port}")
    };
    let names: Vec<&str> = aliases
        .iter()
        .map(String::as_str)
        .filter(|a| !a.is_empty() && !is_ip_literal(a) && *a != host)
        .collect();
    let other = (!names.is_empty()).then(|| names.join(", "));
    let note = if host.is_empty() || is_ip_literal(host) {
        other.map(|n| format!("other names seen for this IP: {n}"))
    } else {
        dest_ip.map(|ip| match other {
            Some(n) => {
                format!("name guessed from DNS; destination IP {ip}; other names for this IP: {n}")
            }
            None => format!("name guessed from DNS; destination IP {ip}"),
        })
    };
    match note {
        Some(n) => format!("{base} ({n})"),
        None => base,
    }
}

fn dbus_prompt<'a>(session: Option<&str>, origin: Origin<'a>, target: DbusTarget) -> Prompt<'a> {
    let values = [
        bus_name(target.bus).to_owned(),
        target.destination.clone(),
        target.object_path.clone(),
        target.interface.clone(),
        target.member.clone(),
        message_kind_name(target.message_kind).to_owned(),
        signature_display(&target.signature).to_owned(),
    ];
    let mut fields = Vec::with_capacity(DBUS_TEXT_FIELDS.len() + target.arguments.len() + 2);
    let mut lines = Vec::with_capacity(DBUS_TEXT_FIELDS.len() + 2);
    for ([id, label, subject], value) in DBUS_TEXT_FIELDS.into_iter().zip(values) {
        lines.push(format!("{subject}: {value}"));
        fields.push(text_field(id, label, value));
    }
    let fd_display = dbus_fd_display(&target);
    let fd_line = if target.fd_metadata.is_empty() {
        "FDs: count=0".to_owned()
    } else {
        format!("FDs: count={}; {fd_display}", target.fd_metadata.len())
    };
    fields.push(text_field("fd_metadata", "FD metadata", fd_display));
    for ([id, label], arg) in DBUS_ARG_FIELDS.into_iter().zip(&target.arguments) {
        fields.push(text_field(id, label, arg.clone()));
    }
    fields.push(comment_field());

    if !target.arguments.is_empty() {
        lines.push(format!("arguments: {}", target.arguments.join(" ")));
    }
    lines.push(fd_line);
    let pres = ApprovalFormPresentation::new("Allow this D-Bus message?", lines.join("\n"));
    let review = review_form(&origin, session, pres, fields);

    Prompt {
        origin,
        review,
        parse_target: Box::new(move |res| {
            let fd_meta = res.values.get("fd_metadata")?;
            let any_fd_metadata = fd_meta == "*";
            if res.values.get("bus")? != bus_name(target.bus)
                || res.values.get("message_kind")? != message_kind_name(target.message_kind)
                || (!any_fd_metadata && fd_meta != &dbus_fd_display(&target))
            {
                return None;
            }
            let mut take = |k: &str| res.values.remove(k);
            let edited = DbusTarget {
                bus: target.bus,
                destination: take("destination")?,
                object_path: take("object_path")?,
                interface: take("interface")?,
                member: take("member")?,
                message_kind: target.message_kind,
                signature: match take("signature")? {
                    sig if sig == "<empty>" => String::new(),
                    sig => sig,
                },
                fd_metadata: if any_fd_metadata {
                    Vec::new()
                } else {
                    target.fd_metadata.clone()
                },
                any_fd_metadata,
                arguments: DBUS_ARG_FIELDS
                    .iter()
                    .zip(&target.arguments)
                    .map(|([id, _], _)| take(id))
                    .collect::<Option<_>>()?,
            };
            let rule = DbusRule::new(edited, "");
            rule.matches(&target).then_some(ApprovalTarget::Dbus {
                target: rule.target,
            })
        }),
    }
}

fn detail(label: &str, value: String) -> ApprovalFormContext {
    ApprovalFormContext {
        label: label.into(),
        value,
    }
}

fn remote_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    request: RemoteRequest,
    entries: Vec<String>,
) -> Prompt<'a> {
    let mut presentation = match &request.access {
        Access::File { access, .. } => filesystem_presentation(*access, request.to_string()),
        Access::Device { access, .. } => {
            resource_presentation(*access, ResourceKind::Device, request.to_string())
        }
        Access::Http {
            request: req, ip, ..
        } => {
            let mut p = http_presentation(req);
            p.subject = format!("{}: {}", request.destinations.join(", "), p.subject);
            p.details.push(detail("Destination IP", ip.to_string()));
            p
        }
        Access::Connect { .. } => {
            ApprovalFormPresentation::new("Allow this network connection?", request.to_string())
        }
        Access::Key { .. } => {
            ApprovalFormPresentation::new("Allow this SSH access?", request.to_string())
        }
    };
    if entries.len() > 1 {
        presentation
            .details
            .push(detail("Matching entries", entries.join(", ")));
    }
    let entry_field = entries
        .first()
        .map(|first| text_field("entry", "Save rule for", first.clone()));

    // Network access saved under an entry reuses the local network dialogs.
    match (&request.access, entry_field) {
        (Access::Http { request: http, .. }, Some(entry_field)) => {
            let prompt = http_prompt(session, origin, Arc::clone(http));
            remote_egress_prompt(prompt, presentation, entry_field, request.access, entries)
        }
        (
            Access::Connect {
                host,
                names,
                port,
                review,
            },
            Some(entry_field),
        ) => {
            let target_host = match names.as_slice() {
                [n] => n.clone(),
                _ => host.to_string(),
            };
            let proto = review.as_ref().map_or("tcp", |r| r.protocol.as_str());
            let prompt = network_prompt(session, origin, NetworkDestination {
                host: Some(target_host),
                port: Some(*port),
                scheme: Some(proto),
                url: None,
                aliases: Vec::new(),
            });
            remote_egress_prompt(prompt, presentation, entry_field, request.access, entries)
        }
        (_, entry_field) => remote_path_prompt(
            session,
            origin,
            presentation,
            entry_field,
            request.access,
            entries,
        ),
    }
}

/// Turn a local HTTP or network prompt into one saving a remote egress rule.
fn remote_egress_prompt(
    mut prompt: Prompt<'_>,
    presentation: ApprovalFormPresentation,
    entry_field: ApprovalFormField,
    access: Access,
    entries: Vec<String>,
) -> Prompt<'_> {
    prompt.review.presentation = Some(presentation);
    let at = prompt.review.fields.len().saturating_sub(1);
    prompt.review.fields.insert(at, entry_field);
    let parse = prompt.parse_target;
    prompt.parse_target = Box::new(move |form| {
        let entry = trimmed(form.values.remove("entry")?);
        if !accepts_entry(&entries, Some(&entry)) {
            return None;
        }
        let rule = if matches!(access, Access::Connect { .. }) {
            let raw = trimmed(form.values.remove("target")?);
            if raw.is_empty() {
                return None;
            }
            EgressRule::Host(raw)
        } else {
            match parse(form)? {
                ApprovalTarget::Http { target } => EgressRule::Http(Box::new(target)),
                ApprovalTarget::NetworkHost { host } => EgressRule::Host(host),
                _ => return None,
            }
        };
        rule.covers(&access)
            .then_some(ApprovalTarget::RemoteNetwork { entry, rule })
    });
    prompt
}

fn remote_path_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    presentation: ApprovalFormPresentation,
    entry_field: Option<ApprovalFormField>,
    access: Access,
    entries: Vec<String>,
) -> Prompt<'a> {
    let mut fields = Vec::new();
    let initial_path = access.literal_rule_path().map(|path| {
        path.into_os_string()
            .into_string()
            .unwrap_or_else(|text| text.to_string_lossy().into_owned())
    });
    let has_path = initial_path.is_some();
    fields.extend(initial_path.map(|path| text_field("target", "Path or pattern", path)));
    fields.extend(entry_field);
    if has_path {
        fields.push(comment_field());
    }
    let review = review_form(&origin, session, presentation, fields);
    Prompt {
        origin,
        review,
        parse_target: Box::new(move |form| {
            let entry = form.values.remove("entry").map(trimmed);
            if !accepts_entry(&entries, entry.as_deref()) {
                return None;
            }
            let path = if let Some(initial) = access.literal_rule_path() {
                let text = form.values.remove("target")?;
                let candidate = (text != initial.to_string_lossy()).then(|| PathBuf::from(text));
                if candidate
                    .as_deref()
                    .is_some_and(|r| !access.accepts_rule_path(r))
                {
                    return None;
                }
                candidate
            } else {
                None
            };
            Some(ApprovalTarget::Remote { entry, path })
        }),
    }
}

fn secret_collection(request: &SecretRequest) -> String {
    if request.is_default_collection {
        "default".to_owned()
    } else {
        request.collection.clone()
    }
}

fn secret_prompt<'a>(
    session: Option<&str>,
    origin: Origin<'a>,
    request: SecretRequest,
) -> Prompt<'a> {
    let package = origin.package.as_deref();
    let attributed = package.is_some();
    let who = package.unwrap_or("sandbox");

    let (mode_label, default_access, target_phrase, partition_display) = match request.partition {
        SecretPartition::OwnPackage => (
            format!(
                "Entire {} partition (recommended)",
                package.unwrap_or("package")
            ),
            SecretAccess::All,
            format!("a secret in {who}'s own partition"),
            format!("{} partition", package.unwrap_or("unattributed")),
        ),
        SecretPartition::Host => (
            "This exact host secret (recommended)".into(),
            request.access,
            "a host secret".to_owned(),
            "host keyring".to_owned(),
        ),
    };
    let access_options = SECRET_ACCESSES
        .iter()
        .filter(|s| s.access.covers(request.access))
        .map(|s| {
            let label = if s.access == request.access {
                format!("{} (requested)", s.label)
            } else {
                s.label.to_owned()
            };
            opt(s.value, label)
        })
        .collect();
    let default_label = if request.attributes.is_empty() {
        request.label.clone()
    } else {
        "<any>".to_owned()
    };
    let verb = match request.operation {
        SecretOperation::GetSecret | SecretOperation::GetSecrets => "read",
        SecretOperation::CreateItem if request.replace => "store or replace",
        SecretOperation::CreateItem => "store",
        SecretOperation::SetSecret => "overwrite",
        SecretOperation::SetAttributes => "modify attributes of",
        SecretOperation::SetLabel => "rename",
        SecretOperation::Delete => "delete",
    };
    let attrs_text = format_secret_attributes(&request.attributes, "");
    let subject = match (request.label.is_empty(), attrs_text.is_empty()) {
        (true, true) => "<unnamed secret>".to_owned(),
        (false, true) => request.label.clone(),
        (true, false) => attrs_text,
        (false, false) => format!("{}\n{attrs_text}", request.label),
    };
    let default_marker = if request.is_default_collection {
        " (default)"
    } else {
        ""
    };
    let mut details = vec![detail(
        "Keyring",
        format!(
            "{}{default_marker} \u{00b7} {partition_display}",
            request.collection
        ),
    )];
    if let Some(batch) = request.batch {
        details.push(detail(
            "Batch",
            format!(
                "item {} of {} (all items must be allowed)",
                batch.index, batch.total
            ),
        ));
    }
    let warning = match (request.partition, request.operation, request.access) {
        (SecretPartition::Host, _, SecretAccess::Delete) => {
            Some("Permanently deletes a host secret outside any package partition.")
        }
        (SecretPartition::Host, SecretOperation::SetSecret, _) => {
            Some("Overwrites an existing host secret outside any package partition.")
        }
        (SecretPartition::OwnPackage, SecretOperation::CreateItem, _) if request.replace => Some(
            "replace=true applies only inside this package's own partition; host secrets are \
             never overwritten.",
        ),
        (_, SecretOperation::SetAttributes | SecretOperation::SetLabel, _) => Some(
            "Changing item metadata requires write permission for both the current and new secret \
             identities.",
        ),
        _ => None,
    };
    let pres = ApprovalFormPresentation {
        heading: format!("Allow {who} to {verb} {target_phrase}?"),
        subject,
        details,
        warning,
        listing: None,
    };
    let mode_opts = vec![
        opt("preset", mode_label),
        opt(
            "custom",
            "Custom selector (edit collection / attributes / label below)",
        ),
    ];
    let fields = vec![
        choice_field("mode", "Rule selector", "preset", mode_opts),
        choice_field(
            "access",
            "Access level",
            default_access.as_str(),
            access_options,
        ),
        text_field("collection", "Collection", secret_collection(&request)),
        text_field(
            "attributes",
            "Attributes",
            format_secret_attributes(&request.attributes, "<any>"),
        ),
        text_field("label", "Label", default_label),
        comment_field(),
    ];
    let review = review_form(&origin, session, pres, fields);
    Prompt {
        origin,
        review,
        parse_target: Box::new(move |res| parse_secret_target(res, &request, attributed)),
    }
}

fn parse_secret_target(
    result: &mut ApprovalFormResult,
    requested: &SecretRequest,
    attributed_package: bool,
) -> Option<ApprovalTarget> {
    if let Some(partition) = result.values.get("partition")
        && partition != requested.partition.as_str()
    {
        return None;
    }
    let access_name = result.values.get("access")?.as_str();
    let access = SECRET_ACCESSES
        .iter()
        .find(|s| s.value == access_name)?
        .access;

    let mut take = |k: &str| result.values.remove(k);
    let target = match take("mode")?.as_str() {
        "preset" => SecretTarget {
            partition: requested.partition,
            collection: secret_collection(requested),
            attributes: match requested.partition {
                SecretPartition::OwnPackage => BTreeMap::new(),
                SecretPartition::Host => requested.attributes.clone(),
            },
            label: (requested.partition == SecretPartition::Host
                && requested.attributes.is_empty())
            .then(|| requested.label.clone()),
            access,
        },
        "custom" => {
            let raw_attrs = take("attributes")?;
            let raw_attrs = raw_attrs.trim();
            let attributes = if raw_attrs.is_empty() || raw_attrs == "<any>" {
                BTreeMap::new()
            } else {
                raw_attrs
                    .split(['\n', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .try_fold(BTreeMap::new(), |mut map, entry| {
                        let (k, v) = entry.split_once('=')?;
                        let (k, v) = (k.trim(), v.trim());
                        if k.is_empty() || k.starts_with(RESERVED_SECRET_ATTRIBUTE_PREFIX) {
                            return None;
                        }
                        map.insert(k.to_owned(), v.to_owned());
                        Some(map)
                    })?
            };
            let label = trimmed(take("label")?);
            SecretTarget {
                partition: requested.partition,
                collection: trimmed(take("collection")?),
                attributes,
                label: (!label.is_empty() && label != "<any>").then_some(label),
                access,
            }
        }
        _ => return None,
    };

    let valid = if result.action == Some(PromptAction::Deny) {
        target.validate().is_ok()
    } else {
        target.validate_for_allow().is_ok()
    };
    (valid && target.matches(requested, attributed_package))
        .then_some(ApprovalTarget::Secret { target })
}
