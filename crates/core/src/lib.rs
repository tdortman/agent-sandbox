//! Shared policy merge, host normalization, session context, and RPC types for
//! agent-sandbox.

#[macro_use]
mod internal;

pub mod approved_bindings;
pub mod argv;

pub mod context;
pub mod dns_cache;
pub mod dns_wire;
pub mod error;
pub mod graphical_env;
pub mod hosts;
pub mod http;
pub mod log_pace;
pub mod merge_policy;
pub mod network_revocation;
pub mod network_snapshot;
pub mod policy;
pub mod policy_replica;
pub mod remote;
pub mod rpc;
pub mod rpc_client;
pub mod scope_target;
pub mod sniff;
pub mod socket_owner;
pub mod transport;
pub mod verdict_map;
pub use agent_sandbox_sysutil::{
    InlineBuf, StackBuf, read_small_file_into, readlink_into, readlinkat_into,
};
pub use approved_bindings::{APPROVED_BINDINGS_PATH, APPROVED_BINDINGS_TTL_SECS, ApprovedBindings};
pub use argv::{parse_argv, render_argv};
pub use context::{
    PeerCredentials, ProcContext, ProcessIds, ResolvedRequestContext, SandboxPaths, daemon_context,
    discover_git_project_root, home_from_uid, is_descendant_of, is_path_descendant, peer_cred_unix,
    peer_exited, process_cgroup_path, process_cwd, read_proc_environ, sandbox_session_id_from_pid,
    wire_context, with_process_cgroup_path,
};
pub use dns_cache::{
    CachedName, CachedNameRef, DEFAULT_CACHE_PATH, DEFAULT_MAX_TTL, DnsCache, lookup_dns_names,
};
pub use dns_wire::{
    DnsMapping, EchRewrite, for_each_mapping_in_response, mappings_from_response,
    response_has_ech_param, rewrite_ech_config, rewrite_ech_config_in_place, strip_dnssec,
};
pub use error::{InvalidScopeError, ProjectPolicyError, ScopeResolveError};
pub use graphical_env::{graphical_session_env, tool_path};
pub use hosts::{
    DnsNameError, HostResolution, NetworkRuleKey, NetworkSortKey, host_pattern_matches,
    host_pattern_matches_ip, is_ip_literal, normalize_dns_name, normalize_dns_name_cow,
    normalize_host, normalize_host_cow, policy_host_for_connect,
};
pub use http::{
    HttpAuthority, HttpContextKey, HttpHost, HttpHostRef, HttpMethod, HttpMethodMatcher,
    HttpMethodRef, HttpParseError, HttpRequest, HttpRule, HttpRuleTarget, HttpScheme,
    HttpSessionMetadata, HttpTarget, HttpTargetRef, HttpUrl, NormalizedHttpPath,
    ParsedHttpRequestRef, PendingHttpId, WireHttpRequest, WireHttpSessionMetadata,
};
pub use merge_policy::{
    ProjectPolicyContext, atomic_write_policy, chown_policy_path, load_policy, merge_layers,
    resolve_policy_write_path, trusted_project_policy_path,
};
pub use policy::{
    DbusBus, DbusFdMetadata, DbusMessageKind, DbusRule, DbusSection, DbusTarget, DeviceAccess,
    DirectNetworkSection, FileAccess, FilesystemRule, FilesystemRuleKey, FilesystemSection,
    HttpSection, InodeIdentity, NetworkRule, NetworkSection, PathResolution, Policy,
    RESERVED_SECRET_ATTRIBUTE_PREFIX, ResourceAccess, ResourceKind, ResourceRule, ResourceRuleKey,
    ResourceSection, RuleSection, SecretAccess, SecretBatchInfo, SecretOperation, SecretPartition,
    SecretRequest, SecretRule, SecretRuleKey, SecretSection, SecretTarget, SocketAccess,
    StaticPolicyAllow, SudoRule, SudoSection, WireSecretAttribute, WireSecretAttributes,
    WireSecretRequest, contains_glob_syntax, contract_home_path, contract_project_path,
    expand_home_path, expand_policy_path, expanded_policy_path, filesystem_approval_paths,
    normalize_directory_traverse_access, open_flags_to_file_access, with_canonical_memo,
};
pub use policy_replica::{
    FilesystemReplica, FilesystemSnapshot, LocalFilesystem, PolicydRpc, REFRESH_INTERVAL,
    SESSION_EXPORT_FILE, SessionExport, SnapshotSource, replayable_destination_verdict,
    session_export_path, session_export_root,
};
pub use rpc::{
    ApprovalScope, ApprovalTarget, AttributionToken, CheckReply, DbusCheckReply, ElevateReply,
    ErrorReply, FilesystemCheckReply, FilesystemMonitorReply, FlowClaimReply, FlowContext,
    FlowProtocol, FlowRegistration, HEARTBEAT_FIELD, Heartbeat, HttpCheckReply,
    MAX_REVIEWED_COMMAND_BYTES, NetworkFlowKey, NetworkFlowSelector, NormalizedPolicyHost,
    PendingSummary, PolicyListing, PolicyListingGroup, PolicyListingKind, PolicyListingRule,
    ProcessIdentity, ProcessStartTimeTicks, ProxyConnectionId, ProxyReply, ProxyReplyBody,
    ProxyRequestId, ProxySessionReply, ProxySessionToken, RegisterUiReply, RequestContext,
    ResourceCheckReply, RpcEnvelope, RpcMessage, RpcReply, RpcRequest, SandboxPackageReply,
    ScopeActionReply, SecretCheckReply, SimpleOkReply, SocketIdentity, SocketInode, StatusReply,
    UiPush, Verdict, VerdictSource, WireDbusFdMetadata, WireDbusTarget, WireStringList,
    decode_rpc_message, parse_rpc_envelope,
};
pub use rpc_client::{PersistentRpcClient, RpcClientError, RpcConnection, policy_rpc};
pub use scope_target::{ScopeContext, ScopeTarget};
pub use sniff::{TcpSniff, is_quic_initial, sniff_tcp};
pub use socket_owner::{
    FastSocketValidation, OwnerResolution, OwnerSnapshot, SocketProtocol, SocketTuple,
    SocketValidation, resolve_owner_snapshot, validate_socket_identity_discover,
    validate_socket_identity_fast_hint,
};
pub use transport::{FlowOwner, NetworkOwnership, scheme_for};
