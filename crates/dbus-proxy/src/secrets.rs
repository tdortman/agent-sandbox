//! Session-bus mediator for freedesktop Secret Service
//! (`org.freedesktop.secrets`).
//!
//! Traps all traffic addressed to `org.freedesktop.secrets` and its pinned
//! unique bus owner (`:1.x`), and Secret Service calls addressed to any other
//! name. Its own lookups use a dedicated side-channel connection, apart from
//! the relay stream and its serials.

use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Display,
    num::NonZeroU32,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use agent_sandbox_core::{
    policy::{
        DbusBus, RESERVED_SECRET_ATTRIBUTE_PREFIX, SecretAccess, SecretBatchInfo, SecretOperation,
        SecretPartition, SecretRequest,
    },
    rpc::{RequestContext, RpcReply, RpcRequest},
    rpc_client::PersistentRpcClient,
};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tracing::debug;
use zbus::{
    Connection, Dict, MatchRule, MessageStream, ObjectPath, Str, Type as ZType, Variant,
    connection::Builder,
    message::{Body, Builder as MessageBuilder, Header, Message, Type},
};

use crate::{
    DBUS_IFACE, DBUS_PATH, ERROR_ACCESS_DENIED, POLICY_TIMEOUT, PROPERTIES_IFACE, RelayError,
};

const SECRETS_NAME: &str = "org.freedesktop.secrets";
const SECRETS_PATH: &str = "/org/freedesktop/secrets";
const COLLECTION_PREFIX: &str = "/org/freedesktop/secrets/collection/";
const ALIAS_PREFIX: &str = "/org/freedesktop/secrets/aliases/";
const OWNERSHIP_ATTR: &str = "agent-sandbox:package";
const ITEM_ATTRS_KEY: &str = "org.freedesktop.Secret.Item.Attributes";
const ITEM_LABEL_KEY: &str = "org.freedesktop.Secret.Item.Label";
const SYNTHESIZED_ATTRS: [&str; 4] = ["Uuid", "Path", "Totp", "xdg:content-type"];

const INTROSPECTABLE_IFACE: &str = "org.freedesktop.DBus.Introspectable";
const PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";
const SESSION_IFACE: &str = "org.freedesktop.Secret.Session";
const PROMPT_IFACE: &str = "org.freedesktop.Secret.Prompt";
const ALLOWED_INTERFACES: [&str; 8] = [
    SERVICE_IFACE,
    COLLECTION_IFACE,
    ITEM_IFACE,
    SESSION_IFACE,
    PROMPT_IFACE,
    PROPERTIES_IFACE,
    INTROSPECTABLE_IFACE,
    PEER_IFACE,
];

const ERROR_IS_LOCKED: &str = "org.freedesktop.Secret.Error.IsLocked";
const ERROR_NO_SUCH_OBJECT: &str = "org.freedesktop.Secret.Error.NoSuchObject";

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const RESOLVE_PACKAGE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_DISCOVERY_ITEMS: usize = 256;
const MAX_GET_SECRETS_BATCH: usize = 64;
const MAX_TRACKED_ITEM_HINTS: usize = 1024;

macro_rules! dbus_structs {
    ($($name:ident $(<$lt:lifetime>)? { $($(#[$attr:meta])* $field:ident : $ty:ty),* $(,)? })*) => {
        $(
            #[derive(Debug, Serialize, Deserialize, ZType)]
            struct $name $(<$lt>)? { $($(#[$attr])* $field: $ty,)* }
        )*
    };
}

// Bodies borrow from the message they are read from, so secret values and
// properties are not copied out of it.
dbus_structs! {
    NameOwnerChangedArgs<'a> { name: &'a str, old_owner: &'a str, new_owner: &'a str }
    PropertiesGetArgs<'a> { interface: &'a str, property: &'a str }
    PropertiesGetAllArgs<'a> { interface: &'a str }
    PropertiesSetArgs<'a> { interface: &'a str, property: &'a str, #[serde(borrow)] value: Variant<'a> }
    PropertiesChangedArgs<'a> {
        interface: &'a str,
        #[serde(borrow)] changed: HashMap<&'a str, Variant<'a>>,
        #[serde(borrow)] invalidated: Vec<&'a str>,
    }
    ServiceSearchItemsReply<'a> {
        #[serde(borrow)] unlocked: Vec<ObjectPath<'a>>,
        #[serde(borrow)] locked: Vec<ObjectPath<'a>>,
    }
    UnlockReply<'a> {
        #[serde(borrow)] unlocked: Vec<ObjectPath<'a>>,
        #[serde(borrow)] prompt: ObjectPath<'a>,
    }
    RawSecret<'a> {
        #[serde(borrow)] session: ObjectPath<'a>,
        parameters: &'a [u8],
        value: &'a [u8],
        content_type: &'a str,
    }
    SetSecretArgs<'a> { #[serde(borrow)] secret: RawSecret<'a> }
    GetSecretsArgs<'a> {
        #[serde(borrow)] items: Vec<ObjectPath<'a>>,
        #[serde(borrow)] session: ObjectPath<'a>,
    }
    CreateItemArgs<'a> {
        #[serde(borrow)] properties: HashMap<&'a str, Variant<'a>>,
        #[serde(borrow)] secret: RawSecret<'a>,
        replace: bool,
    }
    CreateItemReply<'a> {
        #[serde(borrow)] item: ObjectPath<'a>,
        #[serde(borrow)] prompt: ObjectPath<'a>,
    }
}

/// Action returned by [`SecretsMediator::handle_client_message`].
pub enum ClientAction {
    /// Message does not target Secret Service; continue normal D-Bus relay.
    NotSecrets,
    /// Forward the client's original message with rewritten destination and
    /// serial without copying its body or duplicating file descriptors.
    ForwardWithDestination {
        /// Unique bus name of the current Secret Service owner.
        destination: Arc<str>,
        /// Relay-assigned serial number.
        serial: NonZeroU32,
    },
    /// Forward a rebuilt message whose body was filtered by the mediator.
    ForwardRebuilt(Message),
    /// Reject the message with a D-Bus error reply to the client.
    ReplyError {
        /// D-Bus error name (e.g. `org.freedesktop.DBus.Error.AccessDenied`).
        name: &'static str,
        /// Human-readable error detail.
        detail: Cow<'static, str>,
    },
}

/// Action returned by [`SecretsMediator::handle_upstream_message`].
pub enum UpstreamAction<'m> {
    /// Message is not from the trapped Secret Service; continue normal relay.
    NotSecrets,
    /// Send this message to the downstream client without `CheckDbus`: the
    /// upstream message verbatim, or a rebuilt copy with filtered contents.
    Forward(Cow<'m, Message>),
    /// Silently drop this upstream message (e.g. foreign-package signal).
    Drop,
}

enum CallError {
    Reply {
        name: &'static str,
        detail: Cow<'static, str>,
    },
    Fatal(RelayError),
}

impl From<RelayError> for CallError {
    fn from(e: RelayError) -> Self {
        Self::Fatal(e)
    }
}

fn deny(detail: impl Into<Cow<'static, str>>) -> CallError {
    CallError::Reply {
        name: ERROR_ACCESS_DENIED,
        detail: detail.into(),
    }
}

#[derive(Debug, Default)]
struct OwnerState {
    owner: Option<Arc<str>>,
    generation: u64,
}

#[derive(Debug, Clone, Copy)]
enum ReplyKind {
    Unlock,
    CreateItem,
    Delete,
    ServiceSearchItems,
    CollectionSearchItems,
    CollectionItemsProp,
    CollectionGetAllProps,
}

struct PendingReply {
    owner: Arc<str>,
    kind: ReplyKind,
}

struct Call<'a> {
    msg: &'a Message,
    serial: NonZeroU32,
    path: &'a str,
    owner: &'a Arc<str>,
    policy: &'a mut PersistentRpcClient,
    ctx: &'a RequestContext<'a>,
}

impl Call<'_> {
    /// Ask policyd about `request`, handing it back when allowed.
    async fn check(
        &mut self,
        request: SecretRequest,
        err: impl Into<Cow<'static, str>>,
    ) -> Result<SecretRequest, CallError> {
        let req = RpcRequest::CheckSecret {
            request: agent_sandbox_core::WireSecretRequest {
                partition: request.partition,
                collection: Cow::Borrowed(&request.collection),
                is_default_collection: request.is_default_collection,
                attributes: agent_sandbox_core::WireSecretAttributes::from_map(&request.attributes),
                label: Cow::Borrowed(&request.label),
                access: request.access,
                operation: request.operation,
                replace: request.replace,
                batch: request.batch,
            },
            ctx: self.ctx.borrowed(),
        };
        let ok = rpc_call!(self.policy, req, POLICY_TIMEOUT, "CheckSecret", RpcReply::SecretCheck(r) => r.ok && r.verdict.allowed).unwrap_or(false);
        drop(req);
        if ok { Ok(request) } else { Err(deny(err)) }
    }

    fn rebuild<B: Serialize + ZType>(&self, body: &B) -> Result<Message, CallError> {
        Ok(rebuild_body(
            self.msg,
            self.serial,
            None,
            Some(self.owner),
            body,
        )?)
    }
}

enum Plan {
    Pass,
    Track(ReplyKind),
    Rebuilt(Message, Option<ReplyKind>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemOwnership {
    OwnPackage,
    Host,
    OtherPackage,
}

impl ItemOwnership {
    fn is_visible(self) -> bool {
        self != Self::OtherPackage
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CollectionTarget<'a> {
    Concrete(&'a str),
    Alias(&'a str),
}

struct ResolvedCollection {
    segment: String,
    is_default: bool,
}

struct ItemMeta {
    partition: SecretPartition,
    /// The attributes rules match, without reserved and synthesized keys.
    attributes: BTreeMap<String, String>,
    label: String,
    collection: ResolvedCollection,
}

impl ItemMeta {
    fn into_request(
        self,
        access: SecretAccess,
        operation: SecretOperation,
        batch: Option<SecretBatchInfo>,
    ) -> SecretRequest {
        SecretRequest {
            partition: self.partition,
            collection: self.collection.segment,
            is_default_collection: self.collection.is_default,
            attributes: self.attributes,
            label: self.label,
            access,
            operation,
            replace: false,
            batch,
        }
    }
}

enum LookupError {
    IsLocked,
    NoSuchObject,
    Other(String),
}

/// Package identity of the calling sandbox, as far as policyd has told.
enum CallerPackage {
    /// policyd has not answered yet.
    Unresolved,
    /// The sandbox runs `Some` package, or none.
    Resolved(Option<String>),
}

impl CallerPackage {
    fn name(&self) -> Option<&str> {
        match self {
            Self::Unresolved => None,
            Self::Resolved(name) => name.as_deref(),
        }
    }
}

struct ActiveMediator {
    side_channel: Connection,
    owner_state: Arc<Mutex<OwnerState>>,
    owner_watch: JoinHandle<()>,
    last_seen_generation: u64,
    package: CallerPackage,
    in_flight: HashMap<NonZeroU32, PendingReply>,
    tracked_prompts: HashSet<String>,
    /// Bounded cache of item paths observed as visible (`OwnPackage` or `Host`)
    /// so `ItemDeleted` signals for those items can still be forwarded after
    /// the daemon removes the object.
    known_visible_items: HashSet<String>,
}

impl Drop for ActiveMediator {
    fn drop(&mut self) {
        self.owner_watch.abort();
    }
}

/// Deep mediator for freedesktop Secret Service traffic on the session bus.
///
/// On non-session buses (`DbusBus::System`), every call is a no-op returning
/// `NotSecrets`.
pub struct SecretsMediator {
    active: Option<ActiveMediator>,
}

impl SecretsMediator {
    /// Construct a new mediator for `bus`. Opens a dedicated side-channel
    /// connection to `upstream_address` only when `bus == DbusBus::Session`.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError`] if the side-channel connection or owner watch
    /// cannot be established on the session bus.
    pub async fn new(upstream_address: &str, bus: DbusBus) -> Result<Self, RelayError> {
        if bus != DbusBus::Session {
            return Ok(Self { active: None });
        }
        let side_channel = Builder::address(upstream_address).build().await?;
        let watch_stream = Builder::address(upstream_address)
            .build_message_stream()
            .await?;
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(DBUS_IFACE)
            .interface(DBUS_IFACE)
            .member("NameOwnerChanged")
            .arg(0, SECRETS_NAME)
            .build()?;
        Connection::from(&watch_stream)
            .call_method(
                Some(DBUS_IFACE),
                DBUS_PATH,
                Some(DBUS_IFACE),
                "AddMatch",
                &(rule.to_string(),),
            )
            .await?;

        let owner_state = Arc::new(Mutex::new(OwnerState {
            owner: query_name_owner(&side_channel).await,
            generation: 0,
        }));
        let owner_watch = spawn_owner_watcher(watch_stream, Arc::clone(&owner_state));
        Ok(Self {
            active: Some(ActiveMediator {
                side_channel,
                owner_state,
                owner_watch,
                last_seen_generation: 0,
                package: CallerPackage::Unresolved,
                in_flight: HashMap::new(),
                tracked_prompts: HashSet::new(),
                known_visible_items: HashSet::new(),
            }),
        })
    }

    /// Mediate one downstream message sent by the sandboxed client.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError`] only on unrecoverable local message-building
    /// failures. Policy and daemon errors return `ClientAction::ReplyError`.
    pub async fn handle_client_message(
        &mut self,
        msg: &Message,
        serial: NonZeroU32,
        policy: &mut PersistentRpcClient,
        ctx: &RequestContext<'_>,
    ) -> Result<ClientAction, RelayError> {
        let Some(active) = self.active.as_mut() else {
            return Ok(ClientAction::NotSecrets);
        };
        match active.handle_client_message(msg, serial, policy, ctx).await {
            Ok(Some(fwd)) => Ok(fwd),
            Ok(None) => Ok(ClientAction::NotSecrets),
            Err(CallError::Reply { name, detail }) => Ok(ClientAction::ReplyError { name, detail }),
            Err(CallError::Fatal(e)) => Err(e),
        }
    }

    /// Mediate one upstream message received from the host bus.
    ///
    /// # Errors
    ///
    /// Returns [`RelayError`] only on unrecoverable local message-building
    /// failures.
    pub async fn handle_upstream_message<'m>(
        &mut self,
        msg: &'m Message,
    ) -> Result<UpstreamAction<'m>, RelayError> {
        match self.active.as_mut() {
            Some(active) => active.handle_upstream_message(msg).await,
            None => Ok(UpstreamAction::NotSecrets),
        }
    }
}

macro_rules! or_none {
    ($expr:expr) => {
        match $expr {
            Ok(v) => v,
            Err(_) => return Ok(None),
        }
    };
}

impl ActiveMediator {
    fn lock_owner(&self) -> MutexGuard<'_, OwnerState> {
        self.owner_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn apply_generation(&mut self, generation: u64, changed: bool) {
        if changed {
            self.last_seen_generation = generation;
            self.tracked_prompts.clear();
            self.known_visible_items.clear();
        }
    }

    fn sync_owner_generation(&mut self) -> Option<Arc<str>> {
        let state = self.lock_owner();
        let (owner, generation) = (state.owner.clone(), state.generation);
        drop(state);
        self.apply_generation(generation, generation != self.last_seen_generation);
        owner
    }

    async fn resolve_pinned_owner(&mut self) -> Option<Arc<str>> {
        if let Some(owner) = self.sync_owner_generation() {
            return Some(owner);
        }
        let owner = query_name_owner(&self.side_channel).await?;
        let mut state = self.lock_owner();
        let changed = state.owner.as_deref() != Some(&*owner);
        if changed {
            state.owner = Some(Arc::clone(&owner));
            state.generation = state.generation.wrapping_add(1);
        }
        let generation = state.generation;
        drop(state);
        self.apply_generation(generation, changed);
        Some(owner)
    }

    fn check_owner_and_record<'p>(
        &mut self,
        owner: &str,
        paths: impl IntoIterator<Item = &'p str>,
    ) -> Result<(), CallError> {
        if self.sync_owner_generation().as_deref() != Some(owner) {
            return Err(deny("org.freedesktop.secrets owner changed"));
        }
        for path in paths {
            self.record_visible_item(path);
        }
        Ok(())
    }

    async fn ensure_package(
        &mut self,
        policy: &mut PersistentRpcClient,
        ctx: &RequestContext<'_>,
    ) -> bool {
        if matches!(self.package, CallerPackage::Resolved(_)) {
            return true;
        }
        let req = RpcRequest::ResolveSandboxPackage {
            ctx: ctx.borrowed(),
        };
        let Some(pkg) = rpc_call!(policy, req, RESOLVE_PACKAGE_TIMEOUT, "ResolveSandboxPackage", RpcReply::SandboxPackage(r) if r.ok => r.package)
        else {
            return false;
        };
        self.package = CallerPackage::Resolved(pkg);
        true
    }

    async fn handle_client_message(
        &mut self,
        msg: &Message,
        serial: NonZeroU32,
        policy: &mut PersistentRpcClient,
        ctx: &RequestContext<'_>,
    ) -> Result<Option<ClientAction>, CallError> {
        let current_owner = self.sync_owner_generation();
        let h = msg.header();
        let Some(dest) = h.destination().map(|d| d.as_str()) else {
            return Ok(None);
        };
        let is_well_known = dest == SECRETS_NAME;
        // The daemon may own other bus names, through which its objects answer
        // too, so calls on them are trapped whatever their destination.
        if !is_well_known && current_owner.as_deref() != Some(dest) && !is_secret_service_call(&h) {
            return Ok(None);
        }
        // Everything addressed to org.freedesktop.secrets or its unique owner
        // is strictly trapped and never falls through to CheckDbus.
        if msg.message_type() != Type::MethodCall {
            return Err(deny(
                "only method calls are permitted to org.freedesktop.secrets",
            ));
        }
        let owner = self
            .resolve_pinned_owner()
            .await
            .ok_or_else(|| deny("org.freedesktop.secrets has no active owner"))?;
        if !is_well_known && dest != &*owner {
            return Err(deny(
                "Secret Service calls must address org.freedesktop.secrets or its current owner",
            ));
        }
        let iface = h
            .interface()
            .map(|i| i.as_str())
            .ok_or_else(|| deny("Secret Service calls must specify an allowed interface"))?;
        if !ALLOWED_INTERFACES.contains(&iface) {
            return Err(deny(format!(
                "interface `{iface}` is not allowed on org.freedesktop.secrets"
            )));
        }
        let member = h
            .member()
            .map(|m| m.as_str())
            .ok_or_else(|| deny("Secret Service call missing member"))?;
        if !self.ensure_package(policy, ctx).await {
            return Err(deny(
                "unable to verify sandbox package identity for Secret Service call",
            ));
        }

        let mut c = Call {
            msg,
            serial,
            path: h.path().map_or_default(|p| p.as_str()),
            owner: &owner,
            policy,
            ctx,
        };
        let plan = match (iface, member) {
            (SERVICE_IFACE, "OpenSession" | "ReadAlias")
            | (SESSION_IFACE, "Close")
            | (INTROSPECTABLE_IFACE, "Introspect")
            | (PEER_IFACE, "Ping") => Plan::Pass,

            (SERVICE_IFACE, "Lock" | "CreateCollection" | "SetAlias")
            | (COLLECTION_IFACE, "Delete") => {
                return Err(deny(format!(
                    "{iface}.{member} is not permitted from inside a sandbox"
                )));
            }
            (SERVICE_IFACE, "SearchItems") => Plan::Track(ReplyKind::ServiceSearchItems),
            (COLLECTION_IFACE, "SearchItems") => Plan::Track(ReplyKind::CollectionSearchItems),
            (SERVICE_IFACE, "Unlock") => self.handle_unlock(&c).await?,
            (PROMPT_IFACE, "Prompt" | "Dismiss") => {
                let ok = if member == "Dismiss" {
                    self.tracked_prompts.remove(c.path)
                } else {
                    self.tracked_prompts.contains(c.path)
                };
                if !ok {
                    return Err(deny(format!(
                        "Prompt.{member} denied for untracked prompt path"
                    )));
                }
                Plan::Pass
            }
            (PROPERTIES_IFACE, "Get" | "GetAll") => {
                self.handle_properties_read(&c, member == "GetAll").await?
            }
            (PROPERTIES_IFACE, "Set") => self.handle_properties_set(&mut c).await?,
            (ITEM_IFACE, "GetSecret") => {
                decode_arg::<ObjectPath<'_>>(&msg.body(), "malformed Item.GetSecret body")?;
                self.authorize_item(
                    &mut c,
                    SecretAccess::Read,
                    SecretOperation::GetSecret,
                    "Item.GetSecret",
                    None,
                )
                .await?
            }
            (ITEM_IFACE, "SetSecret") => {
                decode_arg::<SetSecretArgs<'_>>(&msg.body(), "malformed Item.SetSecret body")?;
                self.authorize_item(
                    &mut c,
                    SecretAccess::Write,
                    SecretOperation::SetSecret,
                    "Item.SetSecret",
                    None,
                )
                .await?
            }
            (ITEM_IFACE, "Delete") => {
                self.authorize_item(
                    &mut c,
                    SecretAccess::Delete,
                    SecretOperation::Delete,
                    "Item.Delete",
                    Some(ReplyKind::Delete),
                )
                .await?
            }
            (SERVICE_IFACE, "GetSecrets") => self.handle_get_secrets(&mut c).await?,
            (COLLECTION_IFACE, "CreateItem") => self.handle_create_item(&mut c).await?,
            _ => {
                return Err(deny(format!(
                    "{iface}.{member} is not permitted on org.freedesktop.secrets"
                )));
            }
        };

        let serial = c.serial;
        let (fwd, reply) = match plan {
            Plan::Pass => (
                ClientAction::ForwardWithDestination {
                    destination: Arc::clone(&owner),
                    serial,
                },
                None,
            ),
            Plan::Track(k) => (
                ClientAction::ForwardWithDestination {
                    destination: Arc::clone(&owner),
                    serial,
                },
                Some(k),
            ),
            Plan::Rebuilt(m, k) => (ClientAction::ForwardRebuilt(m), k),
        };
        if let Some(kind) = reply {
            self.in_flight.insert(serial, PendingReply { owner, kind });
        }
        Ok(Some(fwd))
    }

    async fn require_accessible_item(
        &self,
        owner: &str,
        path: &str,
        op: &str,
    ) -> Result<ItemMeta, CallError> {
        let seg = parse_item_collection(path)
            .ok_or_else(|| deny(format!("{op} requires a concrete item path")))?;
        let reply = self
            .get_item_prop(owner, path, "Attributes")
            .await
            .map_err(|e| lookup_error(e, path, op))?;
        let body = reply.body();
        let raw_attributes: HashMap<Str<'_>, Str<'_>> =
            property_value(&body, "Attributes").map_err(|e| lookup_error(e, path, op))?;
        let partition = match classify_ownership(&raw_attributes, self.package.name()) {
            ItemOwnership::OwnPackage => SecretPartition::OwnPackage,
            ItemOwnership::Host => SecretPartition::Host,
            ItemOwnership::OtherPackage => {
                return Err(deny(format!("{op} cannot access another package's secret")));
            }
        };
        let label_reply = self
            .get_item_prop(owner, path, "Label")
            .await
            .map_err(|e| lookup_error(e, path, op))?;
        let label_body = label_reply.body();
        let label: Str<'_> =
            property_value(&label_body, "Label").map_err(|e| lookup_error(e, path, op))?;
        let collection = self
            .resolve_concrete_collection(owner, seg.to_owned())
            .await
            .map_err(|e| lookup_error(e, path, op))?;
        Ok(ItemMeta {
            partition,
            attributes: normalize_attributes(&raw_attributes),
            label: label.into(),
            collection,
        })
    }

    async fn handle_unlock(&mut self, c: &Call<'_>) -> Result<Plan, CallError> {
        let body = c.msg.body();
        for obj in decode_arg::<Vec<ObjectPath<'_>>>(&body, "malformed Service.Unlock body")? {
            let path = obj.as_str();
            if is_item_path(path) {
                match self.lookup_item_ownership(c.owner, path).await {
                    Ok(o) if o.is_visible() => self.record_visible_item(path),
                    Ok(_) => {
                        return Err(deny(
                            "Service.Unlock cannot target another package's secret item",
                        ));
                    }
                    // Some daemons (e.g. KeePassXC / oo7-daemon) return
                    // IsLocked on locked items; allow Unlock to proceed so
                    // subsequent operations enforce ownership once unlocked.
                    Err(LookupError::IsLocked) => {}
                    Err(LookupError::NoSuchObject) => {
                        return Err(CallError::Reply {
                            name: ERROR_NO_SUCH_OBJECT,
                            detail: format!("secret item `{path}` does not exist").into(),
                        });
                    }
                    Err(LookupError::Other(detail)) => {
                        debug!(%path, %detail, "Unlock ownership lookup failed; failing closed");
                        return Err(deny("unable to verify item ownership for Unlock"));
                    }
                }
            } else if is_collection_or_alias_path(path) {
                // Collection paths and /aliases/* pass through.
            } else {
                return Err(deny(format!(
                    "Service.Unlock rejected unsupported object path `{path}`"
                )));
            }
        }
        Ok(Plan::Track(ReplyKind::Unlock))
    }

    async fn handle_properties_read(
        &mut self,
        c: &Call<'_>,
        get_all: bool,
    ) -> Result<Plan, CallError> {
        let op = if get_all {
            "Properties.GetAll"
        } else {
            "Properties.Get"
        };
        let body = c.msg.body();
        let (iface, track) = if get_all {
            let a: PropertiesGetAllArgs<'_> =
                decode_arg(&body, "malformed Properties.GetAll body")?;
            (a.interface, Some(ReplyKind::CollectionGetAllProps))
        } else {
            let a: PropertiesGetArgs<'_> = decode_arg(&body, "malformed Properties.Get body")?;
            (
                a.interface,
                (a.property == "Items").then_some(ReplyKind::CollectionItemsProp),
            )
        };
        match iface {
            SERVICE_IFACE => Ok(Plan::Pass),
            COLLECTION_IFACE => Ok(track.map_or(Plan::Pass, Plan::Track)),
            ITEM_IFACE => {
                if !is_item_path(c.path) {
                    return Err(deny(format!("{op} for Item requires a concrete item path")));
                }
                match self.lookup_item_ownership(c.owner, c.path).await {
                    Ok(o) if o.is_visible() => {
                        self.check_owner_and_record(c.owner, [c.path])?;
                        Ok(Plan::Pass)
                    }
                    Ok(_) => Err(deny("secret item belongs to another package's partition")),
                    Err(e) => Err(lookup_error(e, c.path, op)),
                }
            }
            other => Err(deny(format!(
                "{op} on interface `{other}` is not permitted"
            ))),
        }
    }

    async fn authorize_item(
        &mut self,
        c: &mut Call<'_>,
        access: SecretAccess,
        op: SecretOperation,
        op_name: &str,
        reply: Option<ReplyKind>,
    ) -> Result<Plan, CallError> {
        let meta = self
            .require_accessible_item(c.owner, c.path, op_name)
            .await?;
        let req = meta.into_request(access, op, None);
        c.check(req, format!("{op_name} denied by policy")).await?;
        self.check_owner_and_record(c.owner, [c.path])?;
        Ok(reply.map_or(Plan::Pass, Plan::Track))
    }

    async fn handle_get_secrets(&mut self, c: &mut Call<'_>) -> Result<Plan, CallError> {
        let body = c.msg.body();
        let args: GetSecretsArgs<'_> = decode_arg(&body, "malformed Service.GetSecrets body")?;
        if args.items.len() > MAX_GET_SECRETS_BATCH {
            return Err(deny(format!(
                "Service.GetSecrets batch size {} exceeds cap of {MAX_GET_SECRETS_BATCH}",
                args.items.len()
            )));
        }
        // Perform all fresh side-channel lookups first so foreign-package,
        // locked, or missing items fail immediately without spawning spurious
        // approval prompts for earlier items in the batch.
        let mut items = Vec::with_capacity(args.items.len());
        for item in &args.items {
            items.push(
                self.require_accessible_item(c.owner, item.as_str(), "Service.GetSecrets")
                    .await?,
            );
        }
        let total = u32::try_from(items.len())
            .map_err(|_| deny("Service.GetSecrets batch size overflow"))?;
        for (idx, meta) in items.into_iter().enumerate() {
            let index = u32::try_from(idx + 1)
                .map_err(|_| deny("Service.GetSecrets batch index overflow"))?;
            let batch = (total > 1).then_some(SecretBatchInfo { index, total });
            let req = meta.into_request(SecretAccess::Read, SecretOperation::GetSecrets, batch);
            c.check(req, "Service.GetSecrets denied by policy").await?;
        }
        self.check_owner_and_record(c.owner, args.items.iter().map(|i| i.as_str()))?;
        Ok(Plan::Pass)
    }

    async fn handle_create_item(&mut self, c: &mut Call<'_>) -> Result<Plan, CallError> {
        if !is_collection_or_alias_path(c.path) {
            return Err(deny(
                "Collection.CreateItem requires a collection or alias path",
            ));
        }
        const MALFORMED: &str = "malformed Collection.CreateItem body";
        let body = c.msg.body();
        let mut args: CreateItemArgs<'_> = decode_arg(&body, MALFORMED)?;
        let had_attrs = args.properties.contains_key(ITEM_ATTRS_KEY);
        let mut attrs: HashMap<Str<'_>, Str<'_>> = take_prop(
            &mut args.properties,
            ITEM_ATTRS_KEY,
            "Item.Attributes in CreateItem",
            "a{ss}",
        )?;
        if has_reserved_attribute(&attrs) {
            return Err(deny(
                "CreateItem attributes must not use reserved `agent-sandbox:` prefix",
            ));
        }
        let label = match args.properties.get(ITEM_LABEL_KEY) {
            None => "",
            Some(Variant::Str(s)) => s.as_str(),
            Some(_) => return Err(deny("Item.Label in CreateItem must be a string")),
        };
        let resolved = self
            .resolve_collection(c.owner, c.path)
            .await
            .map_err(|e| lookup_error(e, c.path, "Collection.CreateItem"))?;
        let partition = if self.package.name().is_some() {
            SecretPartition::OwnPackage
        } else {
            SecretPartition::Host
        };
        let req = SecretRequest {
            partition,
            collection: resolved.segment,
            is_default_collection: resolved.is_default,
            attributes: normalize_attributes(&attrs),
            label: label.to_owned(),
            access: SecretAccess::Write,
            operation: SecretOperation::CreateItem,
            replace: args.replace,
            batch: None,
        };
        c.check(req, "Collection.CreateItem denied by policy")
            .await?;
        self.check_owner_and_record(c.owner, [])?;
        if let Some(pkg) = self.package.name() {
            attrs.insert(Str::from(OWNERSHIP_ATTR), Str::from(pkg));
            args.properties.insert(ITEM_ATTRS_KEY, Variant::from(attrs));
        } else if had_attrs {
            args.properties.insert(ITEM_ATTRS_KEY, Variant::from(attrs));
        }
        Ok(Plan::Rebuilt(
            c.rebuild(&args)?,
            Some(ReplyKind::CreateItem),
        ))
    }

    async fn handle_properties_set(&mut self, c: &mut Call<'_>) -> Result<Plan, CallError> {
        let body = c.msg.body();
        let args: PropertiesSetArgs<'_> = decode_arg(&body, "malformed Properties.Set body")?;
        if args.interface == COLLECTION_IFACE && args.property == "Label" {
            return Err(deny(
                "Collection.Label modification is not permitted from inside a sandbox",
            ));
        }
        if args.interface != ITEM_IFACE {
            return Err(deny(format!(
                "Properties.Set on {}.{} is denied",
                args.interface, args.property
            )));
        }
        enum Update<'a> {
            Attrs(HashMap<Str<'a>, Str<'a>>),
            Label(Str<'a>),
        }
        let (update, op, op_name) = match args.property {
            "Attributes" => {
                let attrs = HashMap::<Str<'_>, Str<'_>>::try_from(args.value)
                    .map_err(|_| deny("Item.Attributes update must be a{ss}"))?;
                if has_reserved_attribute(&attrs) {
                    return Err(deny(
                        "Item.Attributes update must not use reserved `agent-sandbox:` prefix",
                    ));
                }
                (
                    Update::Attrs(attrs),
                    SecretOperation::SetAttributes,
                    "Properties.Set(Item, Attributes)",
                )
            }
            "Label" => (
                Update::Label(
                    Str::try_from(args.value)
                        .map_err(|_| deny("Item.Label update must be a string"))?,
                ),
                SecretOperation::SetLabel,
                "Properties.Set(Item, Label)",
            ),
            other => {
                return Err(deny(format!(
                    "Properties.Set on {ITEM_IFACE}.{other} is denied"
                )));
            }
        };
        let meta = self
            .require_accessible_item(c.owner, c.path, op_name)
            .await?;
        let owned_by_package = meta.partition == SecretPartition::OwnPackage;
        let old_req = meta.into_request(SecretAccess::Write, op, None);
        let mut request = c
            .check(old_req, format!("{op_name} denied by policy"))
            .await?;
        // The proposed identity needs its own check only when it differs.
        let changed = match &update {
            Update::Attrs(attrs) => {
                let matches_existing = attrs.iter().filter(|(k, _)| is_rule_attribute(k)).try_fold(
                    0_usize,
                    |count, (k, v)| {
                        (request.attributes.get(k.as_str()).map(String::as_str) == Some(v.as_str()))
                            .then_some(count + 1)
                    },
                ) == Some(request.attributes.len());
                if matches_existing {
                    false
                } else {
                    request.attributes = normalize_attributes(attrs);
                    true
                }
            }
            Update::Label(label) => {
                let changed = request.label != label.as_str();
                if changed {
                    request.label.clear();
                    request.label.push_str(label);
                }
                changed
            }
        };
        if changed {
            c.check(request, format!("{op_name} denied for proposed identity"))
                .await?;
        }
        self.check_owner_and_record(c.owner, [c.path])?;
        match update {
            Update::Attrs(mut attrs) => {
                // Preserve any existing ownership tag unconditionally so a
                // sandbox can never move an item out of its secret partition.
                // An item in the own-package partition is tagged with exactly
                // the caller's package name.
                if owned_by_package && let Some(pkg) = self.package.name() {
                    attrs.insert(Str::from(OWNERSHIP_ATTR), Str::from(pkg));
                }
                Ok(Plan::Rebuilt(
                    c.rebuild(&PropertiesSetArgs {
                        interface: ITEM_IFACE,
                        property: "Attributes",
                        value: Variant::from(attrs),
                    })?,
                    None,
                ))
            }
            Update::Label(_) => Ok(Plan::Pass),
        }
    }

    async fn handle_upstream_message<'m>(
        &mut self,
        msg: &'m Message,
    ) -> Result<UpstreamAction<'m>, RelayError> {
        let current_owner = self.sync_owner_generation();
        let h = msg.header();
        let out = match msg.message_type() {
            Type::MethodReturn => {
                let Some(rs) = h.reply_serial() else {
                    return Ok(UpstreamAction::NotSecrets);
                };
                let Some(pending) = self.in_flight.remove(&rs) else {
                    return Ok(UpstreamAction::NotSecrets);
                };
                self.handle_tracked_reply(msg, rs, pending, current_owner.as_deref())
                    .await?
            }
            Type::Error => {
                if let Some(rs) = h.reply_serial() {
                    self.in_flight.remove(&rs);
                }
                return Ok(UpstreamAction::NotSecrets);
            }
            Type::Signal => {
                let Some(sender) = h.sender().map(|s| s.as_str()) else {
                    return Ok(UpstreamAction::NotSecrets);
                };
                if sender != SECRETS_NAME && current_owner.as_deref() != Some(sender) {
                    return Ok(UpstreamAction::NotSecrets);
                }
                let owner = current_owner.as_deref().unwrap_or(sender);
                self.handle_upstream_signal(msg, owner).await?
            }
            Type::MethodCall => return Ok(UpstreamAction::NotSecrets),
        };
        Ok(out.map_or(UpstreamAction::Drop, UpstreamAction::Forward))
    }

    fn track_prompt(&mut self, prompt: &ObjectPath<'_>) {
        let p = prompt.as_str();
        if p != "/" && !p.is_empty() {
            self.tracked_prompts.insert(p.to_owned());
        }
    }

    async fn filter_items_entry(
        &mut self,
        owner: &str,
        props: &mut HashMap<&str, Variant<'_>>,
    ) -> Option<bool> {
        let Some(val) = props.remove("Items") else {
            return Some(false);
        };
        let filtered = self
            .filter_and_sort_items(owner, Vec::<ObjectPath<'_>>::try_from(val).ok()?)
            .await;
        props.insert("Items", Variant::from(filtered));
        Some(true)
    }

    async fn is_visible_item(&mut self, owner: &str, path: &str) -> bool {
        let visible = self
            .lookup_item_ownership(owner, path)
            .await
            .is_ok_and(ItemOwnership::is_visible);
        if visible {
            self.record_visible_item(path);
        }
        visible
    }

    async fn handle_tracked_reply<'m>(
        &mut self,
        msg: &'m Message,
        reply_serial: NonZeroU32,
        pending: PendingReply,
        current_owner: Option<&str>,
    ) -> Result<Option<Cow<'m, Message>>, RelayError> {
        let owner = pending.owner;
        let owner_live = current_owner == Some(&*owner);
        let body = msg.body();
        let serial = msg.header().primary().serial_num();
        macro_rules! reply {
            ($b:expr) => {
                Ok(Some(Cow::Owned(rebuild_body(
                    msg,
                    serial,
                    Some(reply_serial),
                    None,
                    &$b,
                )?)))
            };
        }
        match pending.kind {
            ReplyKind::Unlock => {
                if owner_live && let Ok(r) = body.deserialize::<UnlockReply<'_>>() {
                    self.track_prompt(&r.prompt);
                }
                Ok(Some(Cow::Borrowed(msg)))
            }
            ReplyKind::CreateItem => {
                if owner_live && let Ok(r) = body.deserialize::<CreateItemReply<'_>>() {
                    if is_item_path(r.item.as_str()) {
                        self.record_visible_item(r.item.as_str());
                    }
                    self.track_prompt(&r.prompt);
                }
                Ok(Some(Cow::Borrowed(msg)))
            }
            ReplyKind::Delete => {
                if owner_live && let Ok(p) = body.deserialize::<ObjectPath<'_>>() {
                    self.track_prompt(&p);
                }
                Ok(Some(Cow::Borrowed(msg)))
            }
            ReplyKind::ServiceSearchItems => {
                let r = or_none!(body.deserialize::<ServiceSearchItemsReply<'_>>());
                let unlocked = self.filter_and_sort_items(&owner, r.unlocked).await;
                let locked = self.filter_and_sort_items(&owner, r.locked).await;
                reply!(ServiceSearchItemsReply { unlocked, locked })
            }
            ReplyKind::CollectionSearchItems => {
                let items = or_none!(body.deserialize::<Vec<ObjectPath<'_>>>());
                reply!(self.filter_and_sort_items(&owner, items).await)
            }
            ReplyKind::CollectionItemsProp => {
                let value = or_none!(body.deserialize::<Variant<'_>>());
                let items = or_none!(Vec::<ObjectPath<'_>>::try_from(value));
                reply!(Variant::from(
                    self.filter_and_sort_items(&owner, items).await
                ))
            }
            ReplyKind::CollectionGetAllProps => {
                let mut props = or_none!(body.deserialize::<HashMap<&str, Variant<'_>>>());
                if self.filter_items_entry(&owner, &mut props).await.is_none() {
                    return Ok(None);
                }
                reply!(props)
            }
        }
    }

    async fn handle_upstream_signal<'m>(
        &mut self,
        msg: &'m Message,
        owner: &str,
    ) -> Result<Option<Cow<'m, Message>>, RelayError> {
        let h = msg.header();
        let (Some(iface), Some(member)) = (
            h.interface().map(|i| i.as_str()),
            h.member().map(|m| m.as_str()),
        ) else {
            return Ok(None);
        };
        let path = h.path().map_or_default(|p| p.as_str());
        match (iface, member) {
            (PROMPT_IFACE, "Completed") => Ok(self
                .tracked_prompts
                .remove(path)
                .then_some(Cow::Borrowed(msg))),
            (COLLECTION_IFACE, "ItemCreated" | "ItemChanged") => {
                let body = msg.body();
                let item = or_none!(body.deserialize::<ObjectPath<'_>>());
                Ok(self
                    .is_visible_item(owner, item.as_str())
                    .await
                    .then_some(Cow::Borrowed(msg)))
            }
            (COLLECTION_IFACE, "ItemDeleted") => {
                let body = msg.body();
                let item = or_none!(body.deserialize::<ObjectPath<'_>>());
                let visible = self.known_visible_items.remove(item.as_str())
                    || self
                        .lookup_item_ownership(owner, item.as_str())
                        .await
                        .is_ok_and(ItemOwnership::is_visible);
                Ok(visible.then_some(Cow::Borrowed(msg)))
            }
            (SERVICE_IFACE, "CollectionCreated" | "CollectionChanged" | "CollectionDeleted") => {
                Ok(Some(Cow::Borrowed(msg)))
            }
            (PROPERTIES_IFACE, "PropertiesChanged") => {
                if is_item_path(path) {
                    Ok(self
                        .is_visible_item(owner, path)
                        .await
                        .then_some(Cow::Borrowed(msg)))
                } else if is_collection_or_alias_path(path) {
                    let body = msg.body();
                    let mut args = or_none!(body.deserialize::<PropertiesChangedArgs<'_>>());
                    match self.filter_items_entry(owner, &mut args.changed).await {
                        Some(true) => Ok(Some(Cow::Owned(rebuild_body(
                            msg,
                            h.primary().serial_num(),
                            None,
                            None,
                            &args,
                        )?))),
                        Some(false) => Ok(Some(Cow::Borrowed(msg))),
                        None => Ok(None),
                    }
                } else {
                    Ok((path == SECRETS_PATH).then_some(Cow::Borrowed(msg)))
                }
            }
            _ => Ok(None),
        }
    }

    async fn filter_and_sort_items<'p>(
        &mut self,
        owner: &str,
        items: Vec<ObjectPath<'p>>,
    ) -> Vec<ObjectPath<'p>> {
        let (mut own, mut host) = (
            Vec::with_capacity(items.len().min(MAX_DISCOVERY_ITEMS)),
            Vec::new(),
        );
        for item in items.into_iter().take(MAX_DISCOVERY_ITEMS) {
            let bucket = match self.lookup_item_ownership(owner, item.as_str()).await {
                Ok(ItemOwnership::OwnPackage) => &mut own,
                Ok(ItemOwnership::Host) => &mut host,
                Ok(ItemOwnership::OtherPackage) | Err(_) => continue,
            };
            self.record_visible_item(item.as_str());
            bucket.push(item);
        }
        own.extend(host);
        own
    }

    async fn resolve_collection(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<ResolvedCollection, LookupError> {
        let segment = match parse_collection_or_alias(path) {
            Some(CollectionTarget::Concrete(seg)) => seg.to_owned(),
            Some(CollectionTarget::Alias(alias)) => {
                let seg = self
                    .read_alias(owner, alias, |seg| seg.map(str::to_owned))
                    .await?
                    .ok_or(LookupError::NoSuchObject)?;
                if alias == "default" {
                    return Ok(ResolvedCollection {
                        segment: seg,
                        is_default: true,
                    });
                }
                seg
            }
            None => {
                return Err(LookupError::Other(format!(
                    "invalid collection path `{path}`"
                )));
            }
        };
        self.resolve_concrete_collection(owner, segment).await
    }

    async fn resolve_concrete_collection(
        &self,
        owner: &str,
        segment: String,
    ) -> Result<ResolvedCollection, LookupError> {
        let is_default = self
            .read_alias(owner, "default", |default| {
                default == Some(segment.as_str())
            })
            .await?;
        Ok(ResolvedCollection {
            segment,
            is_default,
        })
    }

    /// Read the collection segment `alias` names, if any, and hand it to
    /// `with`.
    async fn read_alias<R>(
        &self,
        owner: &str,
        alias: &str,
        with: impl FnOnce(Option<&str>) -> R,
    ) -> Result<R, LookupError> {
        let reply = call_side_channel(self.side_channel.call_method(
            Some(owner),
            SECRETS_PATH,
            Some(SERVICE_IFACE),
            "ReadAlias",
            &(alias,),
        ))
        .await?;
        let body = reply.body();
        let path: ObjectPath<'_> = body
            .deserialize()
            .map_err(|e| LookupError::Other(format!("invalid ReadAlias reply: {e}")))?;
        let raw = path.as_str();
        if raw == "/" || raw.is_empty() {
            return Ok(with(None));
        }
        match parse_collection_or_alias(raw) {
            Some(CollectionTarget::Concrete(seg)) => Ok(with(Some(seg))),
            _ => Err(LookupError::Other(format!(
                "ReadAlias(`{alias}`) returned unexpected collection path `{raw}`"
            ))),
        }
    }

    async fn lookup_item_ownership(
        &self,
        owner: &str,
        path: &str,
    ) -> Result<ItemOwnership, LookupError> {
        let reply = self.get_item_prop(owner, path, "Attributes").await?;
        let body = reply.body();
        let raw: Variant<'_> = body
            .deserialize()
            .map_err(|e| LookupError::Other(format!("invalid Attributes property reply: {e}")))?;
        let dict = Dict::try_from(raw)
            .map_err(|e| LookupError::Other(format!("unexpected Attributes property type: {e}")))?;
        let caller_package = self.package.name();
        let mut saw_reserved = false;
        let mut owner_tag: Option<&str> = None;
        for (k, v) in dict.iter() {
            let (Variant::Str(key), Variant::Str(val)) = (k, v) else {
                return Err(LookupError::Other(
                    "unexpected Attributes property type: expected a{ss}".to_owned(),
                ));
            };
            let key = key.as_str();
            if key == OWNERSHIP_ATTR {
                owner_tag = Some(val.as_str());
            } else if key.starts_with(RESERVED_SECRET_ATTRIBUTE_PREFIX) {
                saw_reserved = true;
            }
        }
        Ok(match owner_tag {
            None if saw_reserved => ItemOwnership::OtherPackage,
            None => ItemOwnership::Host,
            Some(tag) if caller_package == Some(tag) => ItemOwnership::OwnPackage,
            Some(_) => ItemOwnership::OtherPackage,
        })
    }

    /// The `Properties.Get` reply for an item property.
    async fn get_item_prop(
        &self,
        owner: &str,
        path: &str,
        property: &str,
    ) -> Result<Message, LookupError> {
        call_side_channel(self.side_channel.call_method(
            Some(owner),
            path,
            Some(PROPERTIES_IFACE),
            "Get",
            &PropertiesGetArgs {
                interface: ITEM_IFACE,
                property,
            },
        ))
        .await
    }

    fn record_visible_item(&mut self, path: &str) {
        if self.known_visible_items.len() >= MAX_TRACKED_ITEM_HINTS {
            self.known_visible_items.clear();
        }
        if !self.known_visible_items.contains(path) {
            self.known_visible_items.insert(path.to_owned());
        }
    }
}

/// Whether `header` names an object or interface of the Secret Service.
fn is_secret_service_call(header: &Header<'_>) -> bool {
    header.path().is_some_and(|path| {
        path.as_str()
            .strip_prefix(SECRETS_PATH)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }) || header
        .interface()
        .is_some_and(|interface| interface.as_str().starts_with("org.freedesktop.Secret."))
}

fn decode_arg<'de, T: Deserialize<'de> + ZType>(
    body: &'de zbus::message::Body,
    err: impl Into<Cow<'static, str>>,
) -> Result<T, CallError> {
    body.deserialize().map_err(|_| deny(err))
}

/// Remove `key` from `props` and convert its value; absent yields the default.
fn take_prop<'a, T: Default + TryFrom<Variant<'a>>>(
    props: &mut HashMap<&str, Variant<'a>>,
    key: &str,
    label: &str,
    expected: &str,
) -> Result<T, CallError> {
    let Some(val) = props.remove(key) else {
        return Ok(T::default());
    };
    T::try_from(val).map_err(|_| deny(format!("{label} must be {expected}")))
}

/// Read the value in a `Properties.Get` reply body, borrowed from it.
fn property_value<'b, T: TryFrom<Variant<'b>>>(
    body: &'b Body,
    property: &str,
) -> Result<T, LookupError>
where
    T::Error: Display,
{
    let raw: Variant<'b> = body
        .deserialize()
        .map_err(|e| LookupError::Other(format!("invalid {property} property reply: {e}")))?;
    T::try_from(raw)
        .map_err(|e| LookupError::Other(format!("unexpected {property} property type: {e}")))
}

async fn call_side_channel(
    call: impl std::future::Future<Output = zbus::Result<Message>>,
) -> Result<Message, LookupError> {
    match tokio::time::timeout(LOOKUP_TIMEOUT, call).await {
        Ok(Ok(reply)) => Ok(reply),
        // zbus reports `org.freedesktop.DBus.Error.*` replies as typed errors.
        Ok(Err(zbus::Error::FDO(e))) if matches!(*e, zbus::fdo::Error::UnknownObject(_)) => {
            Err(LookupError::NoSuchObject)
        }
        Ok(Err(zbus::Error::MethodError(name, detail, _))) => match name.as_str() {
            ERROR_IS_LOCKED => Err(LookupError::IsLocked),
            ERROR_NO_SUCH_OBJECT => Err(LookupError::NoSuchObject),
            other => Err(LookupError::Other(format!(
                "{other}: {}",
                detail.unwrap_or_default()
            ))),
        },
        Ok(Err(e)) => Err(LookupError::Other(e.to_string())),
        Err(_) => Err(LookupError::Other("side-channel lookup timed out".into())),
    }
}

fn lookup_error(error: LookupError, path: &str, op: &str) -> CallError {
    match error {
        LookupError::IsLocked => CallError::Reply {
            name: ERROR_IS_LOCKED,
            detail: "secret item is locked".into(),
        },
        LookupError::NoSuchObject => CallError::Reply {
            name: ERROR_NO_SUCH_OBJECT,
            detail: format!("secret object `{path}` does not exist").into(),
        },
        LookupError::Other(detail) => {
            debug!(%path, %detail, %op, "side-channel secret lookup failed");
            deny(format!("unable to inspect secret object for {op}"))
        }
    }
}

fn has_reserved_attribute(attrs: &HashMap<Str<'_>, Str<'_>>) -> bool {
    attrs
        .keys()
        .any(|k| k.starts_with(RESERVED_SECRET_ATTRIBUTE_PREFIX))
}

/// Whether an item attribute takes part in the identity that rules match.
fn is_rule_attribute(key: &str) -> bool {
    !key.starts_with(RESERVED_SECRET_ATTRIBUTE_PREFIX) && !SYNTHESIZED_ATTRS.contains(&key)
}

fn normalize_attributes(attrs: &HashMap<Str<'_>, Str<'_>>) -> BTreeMap<String, String> {
    attrs
        .iter()
        .filter(|(k, _)| is_rule_attribute(k))
        .map(|(k, v)| (k.as_str().to_owned(), v.as_str().to_owned()))
        .collect()
}

fn classify_ownership(
    attrs: &HashMap<Str<'_>, Str<'_>>,
    caller_package: Option<&str>,
) -> ItemOwnership {
    match attrs.get(OWNERSHIP_ATTR) {
        // Also guard against any unexpected reserved attribute key.
        None if has_reserved_attribute(attrs) => ItemOwnership::OtherPackage,
        None => ItemOwnership::Host,
        Some(tag) if caller_package == Some(tag.as_str()) => ItemOwnership::OwnPackage,
        Some(_) => ItemOwnership::OtherPackage,
    }
}

fn parse_item_collection(path: &str) -> Option<&str> {
    let mut segs = path.strip_prefix(COLLECTION_PREFIX)?.split('/');
    let collection = segs.next().filter(|s| !s.is_empty())?;
    let _item = segs.next().filter(|s| !s.is_empty())?;
    segs.next().is_none().then_some(collection)
}

fn is_item_path(path: &str) -> bool {
    parse_item_collection(path).is_some()
}

fn single_segment<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    path.strip_prefix(prefix)
        .filter(|s| !s.is_empty() && !s.contains('/'))
}

fn parse_collection_or_alias(path: &str) -> Option<CollectionTarget<'_>> {
    single_segment(path, COLLECTION_PREFIX)
        .map(CollectionTarget::Concrete)
        .or_else(|| single_segment(path, ALIAS_PREFIX).map(CollectionTarget::Alias))
}

fn is_collection_or_alias_path(path: &str) -> bool {
    parse_collection_or_alias(path).is_some()
}

fn rebuild_body<B: Serialize + ZType>(
    original: &Message,
    serial: NonZeroU32,
    reply_serial: Option<NonZeroU32>,
    destination: Option<&str>,
    body: &B,
) -> Result<Message, RelayError> {
    let mut b = MessageBuilder::from(original.header())
        .serial(serial)
        .endian(original.body().data().context().endian());
    if let Some(rs) = reply_serial {
        b = b.reply_serial(Some(rs));
    }
    if let Some(d) = destination {
        b = b.destination(d);
    }
    Ok(b.build(body)?)
}

async fn query_name_owner(connection: &Connection) -> Option<Arc<str>> {
    let call = connection.call_method(
        Some(DBUS_IFACE),
        DBUS_PATH,
        Some(DBUS_IFACE),
        "GetNameOwner",
        &(SECRETS_NAME,),
    );
    let reply = tokio::time::timeout(LOOKUP_TIMEOUT, call)
        .await
        .ok()?
        .ok()?;
    let body = reply.body();
    body.deserialize::<&str>().ok().map(Arc::from)
}

fn spawn_owner_watcher(
    mut stream: MessageStream,
    owner_state: Arc<Mutex<OwnerState>>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(Ok(msg)) = stream.next().await {
            let h = msg.header();
            if msg.message_type() != Type::Signal
                || h.interface().map(|i| i.as_str()) != Some(DBUS_IFACE)
                || h.member().map(|m| m.as_str()) != Some("NameOwnerChanged")
            {
                continue;
            }
            let body = msg.body();
            let Ok(args) = body.deserialize::<NameOwnerChangedArgs<'_>>() else {
                continue;
            };
            if args.name != SECRETS_NAME {
                continue;
            }
            let next = (!args.new_owner.is_empty()).then_some(args.new_owner);
            let mut state = owner_state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.owner.as_deref() != next {
                state.owner = next.map(Arc::from);
                state.generation = state.generation.wrapping_add(1);
            }
        }
    })
}
