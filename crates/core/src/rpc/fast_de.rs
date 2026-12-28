//! Single-pass request envelope scanner and untagged/internally-tagged RPC
//! fast-path deserializers that avoid `BTreeMap` and `serde::de::Content`
//! buffering on hot ops and replies.

use std::{
    borrow::Cow,
    collections::BTreeSet,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{
    Deserialize, Deserializer as _,
    de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor},
};
use serde_json::value::RawValue;

/// Allocation-free JSON value skipper for moderate nesting depths.
struct SkipJson(u8);

impl<'de> DeserializeSeed<'de> for SkipJson {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<(), D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.0 >= 32 {
            let _ = IgnoredAny::deserialize(deserializer)?;
            return Ok(());
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for SkipJson {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<(), A::Error>
    where
        A: SeqAccess<'de>,
    {
        while seq.next_element_seed(Self(self.0 + 1))?.is_some() {}
        Ok(())
    }

    fn visit_map<M>(self, mut map: M) -> Result<(), M::Error>
    where
        M: MapAccess<'de>,
    {
        while map.next_key_seed(Self(self.0 + 1))?.is_some() {
            map.next_value_seed(Self(self.0 + 1))?;
        }
        Ok(())
    }
}

use super::{
    CheckReply, DbusCheckReply, ErrorReply, FilesystemCheckReply, FlowClaimReply, HEARTBEAT_FIELD,
    Heartbeat, HttpCheckReply, ProxyReply, ProxyReplyBody, ProxySessionReply, RequestContext,
    ResourceCheckReply, RpcEnvelope, RpcMessage, RpcReply, RpcRequest, SecretCheckReply,
    SimpleOkReply, WireDbusTarget, WireStringList, borrow,
    proxy::{
        AttributionToken, FlowRegistration, NetworkFlowKey, NetworkFlowSelector, ProxyConnectionId,
        ProxyRequestId, ProxySessionToken,
    },
    request::{default_https, default_true},
};
use crate::{
    DnsMapping, Verdict, VerdictSource,
    http::WireHttpRequest,
    policy::{FileAccess, ResourceAccess, ResourceKind, WireSecretRequest},
    remote::{Access, Operation, RemoteHosts},
};

const INLINE_KEYS_LIMIT: usize = 16;

#[allow(
    clippy::large_enum_variant,
    reason = "inline 16 top-level JSON keys avoid heap allocation on normal RPC lines"
)]
enum KeyList<'a> {
    Inline {
        len: usize,
        items: [Option<Cow<'a, str>>; INLINE_KEYS_LIMIT],
    },
    Heap(Vec<Cow<'a, str>>),
}

impl<'a> KeyList<'a> {
    fn new() -> Self {
        Self::Inline {
            len: 0,
            items: std::array::from_fn(|_| None),
        }
    }

    fn push(&mut self, key: Cow<'a, str>) {
        match self {
            Self::Inline { len, items } if *len < INLINE_KEYS_LIMIT => {
                items[*len] = Some(key);
                *len += 1;
            }
            Self::Inline { len, items } => {
                let mut vec = Vec::with_capacity(INLINE_KEYS_LIMIT * 2);
                for slot in &mut items[..*len] {
                    if let Some(existing) = slot.take() {
                        vec.push(existing);
                    }
                }
                vec.push(key);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.push(key),
        }
    }

    fn find_unknown(&self, allowed: &[&str]) -> Option<&str> {
        let is_unknown = |field: &str| field != HEARTBEAT_FIELD && !allowed.contains(&field);
        match self {
            Self::Inline { len, items } => items[..*len]
                .iter()
                .filter_map(Option::as_deref)
                .find(|field| is_unknown(field)),
            Self::Heap(vec) => vec.iter().map(Cow::as_ref).find(|field| is_unknown(field)),
        }
    }
}

struct EnvelopeScan<'a> {
    op: Option<Cow<'a, str>>,
    heartbeat: bool,
    keys: KeyList<'a>,
}

struct EnvelopeScanVisitor;

impl<'de> Visitor<'de> for EnvelopeScanVisitor {
    type Value = EnvelopeScan<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an RPC request JSON object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut op = None;
        let mut heartbeat = false;
        let mut keys = KeyList::new();

        while let Some(key) = map.next_key::<borrow::Text<'de>>()? {
            match &*key.0 {
                "op" => {
                    let raw: &'de RawValue = map.next_value()?;
                    op = serde_json::from_str::<borrow::Text<'de>>(raw.get())
                        .ok()
                        .map(|t| t.0);
                }
                HEARTBEAT_FIELD => {
                    let raw: &'de RawValue = map.next_value()?;
                    heartbeat = raw.get() == "true";
                }
                _ => {
                    map.next_value_seed(SkipJson(0))?;
                }
            }
            keys.push(key.0);
        }

        Ok(EnvelopeScan {
            op,
            heartbeat,
            keys,
        })
    }
}

fn allowed_fields_for_op(op: &str) -> Option<&'static [&'static str]> {
    let allowed: &'static [&'static str] = match op {
        "open_proxy_session" => &["op"],
        "register_network_flow" => &["op", "registration", "owner_fd_hint"],
        "claim_network_flow" => &["op", "proxy_session", "flow", "connection_id"],
        "claim_network_flow_by_source" => &["op", "proxy_session", "selector", "connection_id"],
        "rebind_network_flow" => &[
            "op",
            "proxy_session",
            "attribution_token",
            "connection_id",
            "flow",
        ],
        "check_http" => &[
            "op",
            "proxy_session",
            "request_id",
            "attribution_token",
            "request",
        ],
        "check_network_flow" => &[
            "op",
            "proxy_session",
            "request_id",
            "attribution_token",
            "aliases",
        ],
        "cancel_check" => &["op", "proxy_session", "request_id"],
        "release_network_flow" => &["op", "proxy_session", "attribution_token", "connection_id"],
        "subscribe_frozen_cgroups" | "subscribe_decision_generation" => &["op", "proxy_session"],
        "remote_policy" => &["op", "pid", "pid_start_time", "sandbox_session_id"],
        "remote_dns" => &[
            "op",
            "pid",
            "pid_start_time",
            "sandbox_session_id",
            "packet",
        ],
        "remote_check" => &[
            "op",
            "pid",
            "pid_start_time",
            "sandbox_session_id",
            "destinations",
            "operation",
            "access",
            "deny_paths",
            "probe",
        ],
        _ => return None,
    };
    Some(allowed)
}

#[derive(Deserialize)]
struct CheckArgs<'a> {
    #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
    host: Option<Cow<'a, str>>,
    #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
    connect_host: Option<Cow<'a, str>>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(borrow, default = "default_https")]
    scheme: Cow<'a, str>,
    #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
    url: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    aliases: WireStringList<'a>,
    #[serde(borrow, default)]
    ctx: RequestContext<'a>,
    #[serde(default = "default_true")]
    may_prompt: bool,
}

#[derive(Deserialize)]
struct CheckHttpArgs<'a> {
    proxy_session: ProxySessionToken,
    request_id: ProxyRequestId,
    attribution_token: AttributionToken,
    #[serde(borrow)]
    request: WireHttpRequest<'a>,
}

#[derive(Deserialize)]
struct CheckNetworkFlowArgs<'a> {
    proxy_session: ProxySessionToken,
    request_id: ProxyRequestId,
    attribution_token: AttributionToken,
    #[serde(borrow, default)]
    aliases: WireStringList<'a>,
}

#[derive(Deserialize)]
struct CheckFilesystemArgs<'a> {
    #[serde(borrow, deserialize_with = "borrow::path")]
    path: Cow<'a, Path>,
    #[serde(default)]
    access: FileAccess,
    #[serde(borrow, default)]
    ctx: RequestContext<'a>,
}

#[derive(Deserialize)]
struct CheckResourceArgs<'a> {
    kind: ResourceKind,
    #[serde(borrow, deserialize_with = "borrow::path")]
    path: Cow<'a, Path>,
    #[serde(default)]
    access: ResourceAccess,
    #[serde(borrow, default)]
    ctx: RequestContext<'a>,
}

#[derive(Deserialize)]
struct RegisterNetworkFlowArgs {
    registration: FlowRegistration,
    #[serde(default)]
    owner_fd_hint: Option<u32>,
}

#[derive(Deserialize)]
struct ClaimNetworkFlowArgs {
    proxy_session: ProxySessionToken,
    flow: NetworkFlowKey,
    connection_id: ProxyConnectionId,
}

#[derive(Deserialize)]
struct ClaimNetworkFlowBySourceArgs {
    proxy_session: ProxySessionToken,
    selector: NetworkFlowSelector,
    connection_id: ProxyConnectionId,
}

#[derive(Deserialize)]
struct RebindNetworkFlowArgs {
    proxy_session: ProxySessionToken,
    attribution_token: AttributionToken,
    connection_id: ProxyConnectionId,
    flow: NetworkFlowKey,
}

#[derive(Deserialize)]
struct ReleaseNetworkFlowArgs {
    proxy_session: ProxySessionToken,
    attribution_token: AttributionToken,
    connection_id: ProxyConnectionId,
}

#[derive(Deserialize)]
struct CancelCheckArgs {
    proxy_session: ProxySessionToken,
    request_id: ProxyRequestId,
}

#[derive(Deserialize)]
struct CheckDbusArgs<'a> {
    #[serde(borrow)]
    target: WireDbusTarget<'a>,
    #[serde(borrow, default)]
    ctx: RequestContext<'a>,
}

#[derive(Deserialize)]
struct CheckSecretArgs<'a> {
    #[serde(borrow)]
    request: WireSecretRequest<'a>,
    #[serde(borrow, default)]
    ctx: RequestContext<'a>,
}

#[derive(Deserialize)]
struct RemoteDnsArgs<'a> {
    pid: u32,
    #[serde(default)]
    pid_start_time: Option<u64>,
    #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
    sandbox_session_id: Option<Cow<'a, str>>,
    packet: Cow<'a, [u8]>,
}

#[derive(Deserialize)]
struct RemoteCheckArgs<'a> {
    pid: u32,
    #[serde(default)]
    pid_start_time: Option<u64>,
    #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
    sandbox_session_id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    destinations: WireStringList<'a>,
    operation: Option<Operation>,
    access: Option<Access>,
    #[serde(default)]
    deny_paths: Vec<Cow<'a, Path>>,
    #[serde(default)]
    probe: bool,
}

pub(super) fn parse_rpc_envelope(line: &str) -> Result<RpcEnvelope<'_>, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_str(line);
    let scan = de.deserialize_map(EnvelopeScanVisitor)?;
    de.end()?;

    if let Some(op) = scan.op.as_deref()
        && let Some(allowed) = allowed_fields_for_op(op)
        && let Some(unknown) = scan.keys.find_unknown(allowed)
    {
        return Err(de::Error::custom(format!("unknown field `{unknown}`")));
    }

    let request = match scan.op.as_deref() {
        Some("check") => {
            let a: CheckArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::Check {
                host: a.host,
                connect_host: a.connect_host,
                port: a.port,
                scheme: a.scheme,
                url: a.url,
                aliases: a.aliases,
                ctx: a.ctx,
                may_prompt: a.may_prompt,
            }
        }
        Some("check_http") => {
            let a: CheckHttpArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::CheckHttp {
                proxy_session: a.proxy_session,
                request_id: a.request_id,
                attribution_token: a.attribution_token,
                request: a.request,
            }
        }
        Some("check_network_flow") => {
            let a: CheckNetworkFlowArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::CheckNetworkFlow {
                proxy_session: a.proxy_session,
                request_id: a.request_id,
                attribution_token: a.attribution_token,
                aliases: a.aliases,
            }
        }
        Some("check_filesystem") => {
            let a: CheckFilesystemArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::CheckFilesystem {
                path: a.path,
                access: a.access,
                ctx: a.ctx,
            }
        }
        Some("check_resource") => {
            let a: CheckResourceArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::CheckResource {
                kind: a.kind,
                path: a.path,
                access: a.access,
                ctx: a.ctx,
            }
        }
        Some("register_network_flow") => {
            let a: RegisterNetworkFlowArgs = serde_json::from_str(line)?;
            RpcRequest::RegisterNetworkFlow {
                registration: a.registration,
                owner_fd_hint: a.owner_fd_hint,
            }
        }
        Some("claim_network_flow") => {
            let a: ClaimNetworkFlowArgs = serde_json::from_str(line)?;
            RpcRequest::ClaimNetworkFlow {
                proxy_session: a.proxy_session,
                flow: a.flow,
                connection_id: a.connection_id,
            }
        }
        Some("claim_network_flow_by_source") => {
            let a: ClaimNetworkFlowBySourceArgs = serde_json::from_str(line)?;
            RpcRequest::ClaimNetworkFlowBySource {
                proxy_session: a.proxy_session,
                selector: a.selector,
                connection_id: a.connection_id,
            }
        }
        Some("rebind_network_flow") => {
            let a: RebindNetworkFlowArgs = serde_json::from_str(line)?;
            RpcRequest::RebindNetworkFlow {
                proxy_session: a.proxy_session,
                attribution_token: a.attribution_token,
                connection_id: a.connection_id,
                flow: a.flow,
            }
        }
        Some("release_network_flow") => {
            let a: ReleaseNetworkFlowArgs = serde_json::from_str(line)?;
            RpcRequest::ReleaseNetworkFlow {
                proxy_session: a.proxy_session,
                attribution_token: a.attribution_token,
                connection_id: a.connection_id,
            }
        }
        Some("cancel_check") => {
            let a: CancelCheckArgs = serde_json::from_str(line)?;
            RpcRequest::CancelCheck {
                proxy_session: a.proxy_session,
                request_id: a.request_id,
            }
        }
        Some("check_dbus") => {
            let a: CheckDbusArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::CheckDbus {
                target: a.target,
                ctx: a.ctx,
            }
        }
        Some("check_secret") => {
            let a: CheckSecretArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::CheckSecret {
                request: a.request,
                ctx: a.ctx,
            }
        }
        Some("remote_dns") => {
            let a: RemoteDnsArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::RemoteDns {
                pid: a.pid,
                pid_start_time: a.pid_start_time,
                sandbox_session_id: a.sandbox_session_id,
                packet: a.packet,
            }
        }
        Some("remote_check") => {
            let a: RemoteCheckArgs<'_> = serde_json::from_str(line)?;
            RpcRequest::RemoteCheck {
                pid: a.pid,
                pid_start_time: a.pid_start_time,
                sandbox_session_id: a.sandbox_session_id,
                destinations: a.destinations,
                operation: a.operation,
                access: a.access,
                deny_paths: a.deny_paths,
                probe: a.probe,
            }
        }
        _ => serde_json::from_str(line)?,
    };

    Ok(RpcEnvelope {
        request,
        heartbeat: scan.heartbeat,
    })
}

struct MessageTag<'a> {
    result: Option<Cow<'a, str>>,
    msg_type: Option<Cow<'a, str>>,
}

struct MessageTagVisitor;

impl<'de> Visitor<'de> for MessageTagVisitor {
    type Value = MessageTag<'de>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an RPC message JSON object")
    }

    fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
    where
        M: MapAccess<'de>,
    {
        let mut result = None;
        let mut msg_type = None;

        while let Some(key) = map.next_key::<borrow::Text<'de>>()? {
            match &*key.0 {
                "result" => {
                    let raw: &'de RawValue = map.next_value()?;
                    result = serde_json::from_str::<borrow::Text<'de>>(raw.get())
                        .ok()
                        .map(|t| t.0);
                }
                "type" => {
                    let raw: &'de RawValue = map.next_value()?;
                    msg_type = serde_json::from_str::<borrow::Text<'de>>(raw.get())
                        .ok()
                        .map(|t| t.0);
                }
                _ => {
                    map.next_value_seed(SkipJson(0))?;
                }
            }
        }

        Ok(MessageTag { result, msg_type })
    }
}

#[derive(Deserialize)]
struct FlatVerdictReplyWire<'a> {
    ok: bool,
    allowed: bool,
    #[serde(borrow)]
    source: borrow::Text<'a>,
    #[serde(borrow, default, deserialize_with = "borrow::optional_text")]
    error: Option<Cow<'a, str>>,
}

struct DecodedVerdictReply {
    ok: bool,
    verdict: Verdict,
    error: Option<Cow<'static, str>>,
}

fn parse_verdict_reply(text: &str) -> Result<DecodedVerdictReply, serde_json::Error> {
    let wire: FlatVerdictReplyWire<'_> = serde_json::from_str(text)?;
    let source =
        VerdictSource::from_wire(wire.allowed, &wire.source.0).map_err(de::Error::custom)?;
    Ok(DecodedVerdictReply {
        ok: wire.ok,
        verdict: Verdict {
            allowed: wire.allowed,
            source,
        },
        error: wire.error.map(|msg| Cow::Owned(msg.into_owned())),
    })
}

#[derive(Deserialize)]
struct FrozenCgroupsWire {
    cgroups: Arc<BTreeSet<PathBuf>>,
}

#[derive(Deserialize)]
struct DecisionGenerationWire {
    generation: u64,
}

#[derive(Deserialize)]
struct RemoteDecisionWire {
    allowed: Option<bool>,
    #[serde(default)]
    cacheable: bool,
}

#[derive(Deserialize)]
struct RemoteDnsWire {
    mappings: Vec<DnsMapping>,
}

#[derive(Deserialize)]
struct RemotePolicyWire {
    remote_hosts: RemoteHosts,
    #[serde(default)]
    decision_generation: u64,
    #[serde(default)]
    sandbox_session_id: Option<String>,
    #[serde(default)]
    nix_store_read_allowed: bool,
}

/// Decode an [`RpcMessage`] from a JSON line without double-buffering through
/// `serde`'s untagged `Content` representation on heartbeats and hot reply
/// variants.
///
/// # Errors
///
/// Returns a [`serde_json::Error`] when `bytes` is not valid UTF-8 JSON or
/// does not match any [`RpcMessage`] variant.
pub fn decode_rpc_message(bytes: &[u8]) -> Result<RpcMessage, serde_json::Error> {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return serde_json::from_slice(bytes);
    };

    let mut de = serde_json::Deserializer::from_str(text);
    let Ok(tag) = de.deserialize_map(MessageTagVisitor) else {
        return serde_json::from_slice(bytes);
    };
    if de.end().is_err() {
        return serde_json::from_slice(bytes);
    }

    if tag.result.is_none() && tag.msg_type.as_deref() == Some("heartbeat") {
        return Ok(RpcMessage::Heartbeat(Heartbeat::Alive));
    }

    if tag.msg_type.is_some() {
        return serde_json::from_slice(bytes);
    }

    let reply = match tag.result.as_deref() {
        Some("proxy") => {
            let wire: ProxyReply = serde_json::from_slice(bytes)?;
            let _ = &wire.reply as &ProxyReplyBody;
            RpcReply::Proxy(wire)
        }
        Some("check") => {
            let r = parse_verdict_reply(text)?;
            RpcReply::Check(CheckReply {
                ok: r.ok,
                verdict: r.verdict,
                error: r.error,
            })
        }
        Some("http_check") => {
            let r = parse_verdict_reply(text)?;
            RpcReply::HttpCheck(HttpCheckReply {
                ok: r.ok,
                verdict: r.verdict,
                error: r.error,
            })
        }
        Some("filesystem_check") => {
            let r = parse_verdict_reply(text)?;
            RpcReply::FilesystemCheck(FilesystemCheckReply {
                ok: r.ok,
                verdict: r.verdict,
                error: r.error,
            })
        }
        Some("resource_check") => {
            let r = parse_verdict_reply(text)?;
            RpcReply::ResourceCheck(ResourceCheckReply {
                ok: r.ok,
                verdict: r.verdict,
                error: r.error,
            })
        }
        Some("dbus_check") => {
            let r = parse_verdict_reply(text)?;
            RpcReply::DbusCheck(DbusCheckReply {
                ok: r.ok,
                verdict: r.verdict,
                error: r.error,
            })
        }
        Some("secret_check") => {
            let r = parse_verdict_reply(text)?;
            RpcReply::SecretCheck(SecretCheckReply {
                ok: r.ok,
                verdict: r.verdict,
                error: r.error,
            })
        }
        Some("flow_claim") => RpcReply::FlowClaim(serde_json::from_slice::<FlowClaimReply>(bytes)?),
        Some("proxy_session") => {
            RpcReply::ProxySession(serde_json::from_slice::<ProxySessionReply>(bytes)?)
        }
        Some("frozen_cgroups") => {
            let w: FrozenCgroupsWire = serde_json::from_slice(bytes)?;
            RpcReply::FrozenCgroups { cgroups: w.cgroups }
        }
        Some("decision_generation") => {
            let w: DecisionGenerationWire = serde_json::from_slice(bytes)?;
            RpcReply::DecisionGeneration {
                generation: w.generation,
            }
        }
        Some("remote_decision") => {
            let w: RemoteDecisionWire = serde_json::from_slice(bytes)?;
            RpcReply::RemoteDecision {
                allowed: w.allowed,
                cacheable: w.cacheable,
            }
        }
        Some("remote_dns") => {
            let w: RemoteDnsWire = serde_json::from_slice(bytes)?;
            RpcReply::RemoteDns {
                mappings: w.mappings,
            }
        }
        Some("remote_policy") => {
            let w: RemotePolicyWire = serde_json::from_slice(bytes)?;
            RpcReply::RemotePolicy {
                remote_hosts: w.remote_hosts,
                decision_generation: w.decision_generation,
                sandbox_session_id: w.sandbox_session_id,
                nix_store_read_allowed: w.nix_store_read_allowed,
            }
        }
        Some("simple") => RpcReply::Simple(serde_json::from_slice::<SimpleOkReply>(bytes)?),
        Some("error") => RpcReply::Error(serde_json::from_slice::<ErrorReply>(bytes)?),
        _ => return serde_json::from_slice(bytes),
    };

    Ok(RpcMessage::Reply(reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_envelope_and_reply_decoding_match_serde() {
        let check_line =
            r#"{"op":"check","host":"example.com","port":443,"heartbeat":true,"ctx":{"pid":42}}"#;
        let env = parse_rpc_envelope(check_line).unwrap();
        assert!(env.heartbeat);
        let RpcRequest::Check {
            host, port, ctx, ..
        } = env.request
        else {
            panic!("expected Check");
        };
        assert_eq!(host.as_deref(), Some("example.com"));
        assert_eq!(port, Some(443));
        assert_eq!(ctx.pid, Some(42));

        // Unknown field rejected on strict proxy ops.
        let bad_proxy = r#"{"op":"check_network_flow","proxy_session":"s","request_id":1,"attribution_token":"t","extra":1}"#;
        assert!(parse_rpc_envelope(bad_proxy).is_err());

        // Heartbeat with and without extra fields.
        assert!(matches!(
            decode_rpc_message(br#"{"type":"heartbeat"}"#).unwrap(),
            RpcMessage::Heartbeat(Heartbeat::Alive)
        ));

        // Reply with unknown extra field succeeds.
        let reply_bytes =
            br#"{"result":"check","ok":true,"allowed":true,"source":"static","future_field":123}"#;
        let RpcMessage::Reply(RpcReply::Check(c)) = decode_rpc_message(reply_bytes).unwrap() else {
            panic!("expected Check reply");
        };
        assert!(c.verdict.allowed);

        // Dual `result` + `type` falls back cleanly to serde untagged decoding.
        let dual = br#"{"result":"simple","type":"heartbeat","ok":true}"#;
        let fast = decode_rpc_message(dual).is_ok();
        let std_de = serde_json::from_slice::<RpcMessage>(dual).is_ok();
        assert_eq!(fast, std_de);
    }
}
