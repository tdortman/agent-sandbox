//! Policy types, access lattice, matching, and validation for the `secrets`
//! capability (`org.freedesktop.secrets`).

use std::{borrow::Cow, collections::BTreeMap, fmt, sync::Arc};

use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{MapAccess, Visitor},
    ser::SerializeMap,
};

use crate::{hosts::glob_matches, policy::contains_glob_syntax};

/// Reserved attribute prefix owned exclusively by the `dbus-proxy` mediator.
///
/// Sandboxed clients and policy rules may never set or match keys starting with
/// this prefix.
pub const RESERVED_SECRET_ATTRIBUTE_PREFIX: &str = "agent-sandbox:";

/// Ownership boundary inside the host keyring daemon separating package
/// secrets from host secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPartition {
    /// Secrets owned by the calling declared package's secret partition.
    OwnPackage,

    /// Secrets in the host keyring daemon not owned by any package partition.
    Host,
}

impl_as_str_display!(SecretPartition, SecretAccess, SecretOperation);

impl SecretPartition {
    /// Return the stable wire / policy-file name of this partition.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OwnPackage => "own_package",
            Self::Host => "host",
        }
    }
}

/// Access level for a secret capability rule or runtime secret request.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SecretAccess {
    /// Read secret values (`GetSecret`, `GetSecrets`).
    #[default]
    Read,

    /// Create or modify secrets and metadata (`CreateItem`, `SetSecret`,
    /// `SetAttributes`, `SetLabel`).
    Write,

    /// Both read and write secret access.
    ReadWrite,

    /// Delete secret items (`Item.Delete`).
    Delete,

    /// Every secret access level (read, write, and delete).
    All,
}

impl SecretAccess {
    /// Return the stable wire / policy-file name of this access level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::ReadWrite => "read_write",
            Self::Delete => "delete",
            Self::All => "all",
        }
    }

    /// Whether this access level covers `requested`.
    #[must_use]
    pub const fn covers(self, requested: Self) -> bool {
        match self {
            Self::All => true,
            Self::ReadWrite => matches!(requested, Self::Read | Self::Write | Self::ReadWrite),
            Self::Read => matches!(requested, Self::Read),
            Self::Write => matches!(requested, Self::Write),
            Self::Delete => matches!(requested, Self::Delete),
        }
    }

    /// Whether `self` covers every access level that `other` covers.
    #[must_use]
    pub const fn access_superset(self, other: Self) -> bool {
        self.covers(other)
    }

    /// Smallest policy access level that covers both `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        if self.covers(other) {
            self
        } else if other.covers(self) {
            other
        } else if matches!(
            (self, other),
            (Self::Read, Self::Write) | (Self::Write, Self::Read)
        ) {
            Self::ReadWrite
        } else {
            Self::All
        }
    }
}

/// Specific Secret Service operation intercepted by `dbus-proxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretOperation {
    /// `org.freedesktop.Secret.Item.GetSecret`.
    GetSecret,

    /// `org.freedesktop.Secret.Service.GetSecrets`.
    GetSecrets,

    /// `org.freedesktop.Secret.Collection.CreateItem`.
    CreateItem,

    /// `org.freedesktop.Secret.Item.SetSecret`.
    SetSecret,

    /// `org.freedesktop.DBus.Properties.Set` on `Item.Attributes`.
    SetAttributes,

    /// `org.freedesktop.DBus.Properties.Set` on `Item.Label`.
    SetLabel,

    /// `org.freedesktop.Secret.Item.Delete`.
    Delete,
}

impl SecretOperation {
    /// Return the stable wire name of this operation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GetSecret => "get_secret",
            Self::GetSecrets => "get_secrets",
            Self::CreateItem => "create_item",
            Self::SetSecret => "set_secret",
            Self::SetAttributes => "set_attributes",
            Self::SetLabel => "set_label",
            Self::Delete => "delete",
        }
    }
}

/// Position of one item within a multi-item `Service.GetSecrets` batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretBatchInfo {
    /// 1-based position of this item within a multi-item `Service.GetSecrets`
    /// call.
    pub index: u32,

    /// Total number of items in the batch.
    pub total: u32,
}

/// One borrowed key/value attribute in a [`WireSecretRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireSecretAttribute<'a> {
    /// Attribute key.
    pub key: Cow<'a, str>,
    /// Attribute value.
    pub value: Cow<'a, str>,
}

const INLINE_SECRET_ATTRS: usize = 8;

/// Inline-first attribute list for [`WireSecretRequest`], covariant in `'a`.
#[allow(
    clippy::large_enum_variant,
    reason = "inline attributes avoid heap allocation on normal Secret Service lookups"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireSecretAttributes<'a> {
    /// Attributes stored inline without heap allocation.
    Inline {
        /// Number of populated entries in `items`.
        len: u8,
        /// Inline storage slots.
        items: [Option<WireSecretAttribute<'a>>; INLINE_SECRET_ATTRS],
    },
    /// Attributes overflowing inline capacity.
    Heap(Vec<WireSecretAttribute<'a>>),
}

impl Default for WireSecretAttributes<'_> {
    fn default() -> Self {
        Self::Inline {
            len: 0,
            items: [const { None }; INLINE_SECRET_ATTRS],
        }
    }
}

impl<'a> WireSecretAttributes<'a> {
    /// Return an empty inline attribute list.
    #[must_use]
    pub const fn empty() -> Self {
        Self::Inline {
            len: 0,
            items: [const { None }; INLINE_SECRET_ATTRS],
        }
    }

    /// Construct from an owned [`BTreeMap`] by borrowing keys and values.
    #[must_use]
    pub fn from_map(map: &'a BTreeMap<String, String>) -> Self {
        let mut attrs = Self::empty();
        for (k, v) in map {
            attrs.insert(Cow::Borrowed(k.as_str()), Cow::Borrowed(v.as_str()));
        }
        attrs
    }

    /// Insert a key/value attribute, replacing any existing entry with the same
    /// key.
    pub fn insert(&mut self, key: Cow<'a, str>, value: Cow<'a, str>) {
        match self {
            Self::Inline { len, items } => {
                let count = usize::from(*len);
                for slot in &mut items[..count] {
                    if let Some(existing) = slot
                        && existing.key == key
                    {
                        existing.value = value;
                        return;
                    }
                }
                if count < INLINE_SECRET_ATTRS {
                    items[count] = Some(WireSecretAttribute { key, value });
                    *len += 1;
                } else {
                    let mut vec = Vec::with_capacity(INLINE_SECRET_ATTRS * 2);
                    for slot in &mut items[..count] {
                        if let Some(existing) = slot.take() {
                            vec.push(existing);
                        }
                    }
                    vec.push(WireSecretAttribute { key, value });
                    *self = Self::Heap(vec);
                }
            }
            Self::Heap(vec) => {
                if let Some(existing) = vec.iter_mut().find(|entry| entry.key == key) {
                    existing.value = value;
                } else {
                    vec.push(WireSecretAttribute { key, value });
                }
            }
        }
    }

    /// Look up an attribute value by key.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.iter()
            .find(|attr| attr.key == key)
            .map(|attr| attr.value.as_ref())
    }

    /// Whether there are no attributes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        match self {
            Self::Inline { len, .. } => *len == 0,
            Self::Heap(vec) => vec.is_empty(),
        }
    }

    /// Number of stored attributes.
    #[must_use]
    pub const fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => *len as usize,
            Self::Heap(vec) => vec.len(),
        }
    }

    /// Iterate over all stored attributes.
    pub fn iter(&self) -> impl Iterator<Item = &WireSecretAttribute<'a>> {
        let slice = match self {
            Self::Inline { len, items } => &items[..usize::from(*len)],
            Self::Heap(_) => &[],
        };
        let heap = match self {
            Self::Inline { .. } => &[][..],
            Self::Heap(vec) => vec.as_slice(),
        };
        slice.iter().filter_map(Option::as_ref).chain(heap.iter())
    }

    /// Convert into an owned [`BTreeMap`].
    #[must_use]
    pub fn into_map(self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        match self {
            Self::Inline { len, items } => {
                for attr in items.into_iter().take(usize::from(len)).flatten() {
                    map.insert(attr.key.into_owned(), attr.value.into_owned());
                }
            }
            Self::Heap(vec) => {
                for attr in vec {
                    map.insert(attr.key.into_owned(), attr.value.into_owned());
                }
            }
        }
        map
    }
}

impl Serialize for WireSecretAttributes<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.len()))?;
        for attr in self.iter() {
            map.serialize_entry(attr.key.as_ref(), attr.value.as_ref())?;
        }
        map.end()
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for WireSecretAttributes<'a> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AttrsVisitor<'a>(std::marker::PhantomData<&'a ()>);

        #[derive(Deserialize)]
        struct BorrowedStr<'a>(#[serde(borrow)] Cow<'a, str>);

        impl<'de: 'a, 'a> Visitor<'de> for AttrsVisitor<'a> {
            type Value = WireSecretAttributes<'a>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of secret attribute strings")
            }

            fn visit_map<M>(self, mut access: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut attrs = WireSecretAttributes::empty();
                while let Some(key) = access.next_key::<BorrowedStr<'a>>()? {
                    let value = access.next_value::<BorrowedStr<'a>>()?;
                    attrs.insert(key.0, value.0);
                }
                Ok(attrs)
            }
        }

        deserializer.deserialize_map(AttrsVisitor(std::marker::PhantomData))
    }
}

/// Borrowed wire representation of [`SecretRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireSecretRequest<'a> {
    /// Partition the target secret belongs to.
    pub partition: SecretPartition,

    /// Resolved concrete collection segment (e.g. `kdewallet`, `login`).
    #[serde(borrow)]
    pub collection: Cow<'a, str>,

    /// Whether `collection` is currently the target of
    /// `/org/freedesktop/secrets/aliases/default`.
    pub is_default_collection: bool,

    /// Normalized client attributes.
    #[serde(borrow, default)]
    pub attributes: WireSecretAttributes<'a>,

    /// Human-readable item label.
    #[serde(borrow)]
    pub label: Cow<'a, str>,

    /// Required access level (`Read`, `Write`, or `Delete`).
    pub access: SecretAccess,

    /// Intercepted Secret Service operation.
    pub operation: SecretOperation,

    /// Set on `CreateItem` calls to surface replace context in prompts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace: bool,

    /// Present only for multi-item `Service.GetSecrets` batches (`total > 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<SecretBatchInfo>,
}

impl WireSecretRequest<'_> {
    /// Convert into an owned [`SecretRequest`].
    #[must_use]
    pub fn into_owned(self) -> SecretRequest {
        SecretRequest {
            partition: self.partition,
            collection: self.collection.into_owned(),
            is_default_collection: self.is_default_collection,
            attributes: self.attributes.into_map(),
            label: self.label.into_owned(),
            access: self.access,
            operation: self.operation,
            replace: self.replace,
            batch: self.batch,
        }
    }
}

/// Runtime secret operation intercepted by `dbus-proxy` and evaluated by
/// `policyd`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretRequest {
    /// Partition the target secret belongs to.
    pub partition: SecretPartition,

    /// Resolved concrete collection segment (e.g. `kdewallet`, `login`).
    pub collection: String,

    /// Whether `collection` is currently the target of
    /// `/org/freedesktop/secrets/aliases/default`.
    pub is_default_collection: bool,

    /// Normalized client attributes (daemon-synthesized keys and
    /// `agent-sandbox:*` removed).
    #[serde(default)]
    pub attributes: BTreeMap<String, String>,

    /// Human-readable item label.
    pub label: String,

    /// Required access level (`Read`, `Write`, or `Delete`).
    pub access: SecretAccess,

    /// Intercepted Secret Service operation.
    pub operation: SecretOperation,

    /// Set on `CreateItem` calls to surface replace context in prompts.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace: bool,

    /// Present only for multi-item `Service.GetSecrets` batches (`total > 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch: Option<SecretBatchInfo>,
}

fn default_secret_collection() -> String {
    "default".to_owned()
}

/// Durable rule pattern stored in policy files and runtime session buckets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretTarget {
    /// Secret partition matched by this rule.
    pub partition: SecretPartition,

    /// Collection selector (`default`, a concrete collection name, or a glob
    /// such as `*`).
    #[serde(default = "default_secret_collection")]
    pub collection: String,

    /// Subset client attribute patterns (`key -> literal or glob`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,

    /// Optional item label pattern (`literal or glob`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,

    /// Secret access level granted or denied by this rule.
    pub access: SecretAccess,
}

impl SecretTarget {
    /// Build the narrowest durable [`SecretTarget`] matching a runtime
    /// [`SecretRequest`].
    ///
    /// Uses `"default"` when `req.is_default_collection` is set, preserves all
    /// normalized client attributes, and includes the exact label when
    /// `req.attributes` is empty so label-only host secrets remain valid allow
    /// targets.
    #[must_use]
    pub fn exact_for_request(req: &SecretRequest) -> Self {
        Self {
            partition: req.partition,
            collection: if req.is_default_collection {
                default_secret_collection()
            } else {
                req.collection.clone()
            },
            attributes: req.attributes.clone(),
            label: req.attributes.is_empty().then(|| req.label.clone()),
            access: req.access,
        }
    }

    /// The durable identity of a rule on this target, without access level.
    #[must_use]
    pub fn key(&self) -> SecretRuleKey<'_> {
        SecretRuleKey {
            partition: self.partition,
            collection: &self.collection,
            attributes: &self.attributes,
            label: self.label.as_deref(),
        }
    }

    /// Validate invariants required for every secret rule (allow or deny).
    ///
    /// # Errors
    ///
    /// Returns a static error reason if `collection` is empty or any attribute
    /// key uses the reserved `agent-sandbox:` prefix.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.collection.is_empty() {
            return Err("secret rule collection must not be empty");
        }

        if self
            .attributes
            .keys()
            .any(|key| key.starts_with(RESERVED_SECRET_ATTRIBUTE_PREFIX))
        {
            return Err("secret rule attributes must not use reserved `agent-sandbox:` prefix");
        }

        Ok(())
    }

    /// Validate guardrails required for secret **allow** rules.
    ///
    /// # Errors
    ///
    /// Returns a static error reason if [`Self::validate`] fails or if a `host`
    /// allow rule has neither attributes nor a label.
    pub fn validate_for_allow(&self) -> Result<(), &'static str> {
        self.validate()?;

        if self.partition == SecretPartition::Host
            && self.attributes.is_empty()
            && self.label.is_none()
        {
            return Err("host secret allow rule must specify at least one attribute or a label");
        }

        Ok(())
    }

    /// Whether this durable target matches runtime secret request `req`.
    ///
    /// `attributed_package` indicates whether the caller is attributed to a
    /// declared package; `own_package` rules never match unattributed callers.
    #[must_use]
    pub fn matches(&self, req: &SecretRequest, attributed_package: bool) -> bool {
        self.matches_fields(
            req.partition,
            req.access,
            &req.collection,
            req.is_default_collection,
            &req.label,
            |key| req.attributes.get(key).map(String::as_str),
            attributed_package,
        )
    }

    /// Whether this durable target matches borrowed wire secret request `req`.
    #[must_use]
    pub fn matches_wire(&self, req: &WireSecretRequest<'_>, attributed_package: bool) -> bool {
        self.matches_fields(
            req.partition,
            req.access,
            &req.collection,
            req.is_default_collection,
            &req.label,
            |key| req.attributes.get(key),
            attributed_package,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "shared matcher avoids allocating a SecretRequest from WireSecretRequest"
    )]
    fn matches_fields<'a>(
        &self,
        partition: SecretPartition,
        access: SecretAccess,
        collection: &str,
        is_default_collection: bool,
        label: &str,
        get_attr: impl Fn(&str) -> Option<&'a str>,
        attributed_package: bool,
    ) -> bool {
        if self.validate().is_err() {
            return false;
        }

        if self.partition == SecretPartition::OwnPackage && !attributed_package {
            return false;
        }

        if self.partition != partition || !self.access.covers(access) {
            return false;
        }

        let collection_matches = self.collection == "*"
            || (self.collection == "default" && is_default_collection)
            || self.collection == collection
            || glob_matches(&self.collection, collection);
        if !collection_matches {
            return false;
        }

        let attributes_match = self.attributes.iter().all(|(key, pattern)| {
            get_attr(key).is_some_and(|value| value == pattern || glob_matches(pattern, value))
        });
        if !attributes_match {
            return false;
        }

        if let Some(pattern) = &self.label
            && label != pattern
            && !glob_matches(pattern, label)
        {
            return false;
        }

        true
    }

    /// Whether `self` provably covers every runtime secret request that `other`
    /// can match.
    ///
    /// Used during deny-wins policy merging: collection matching stays
    /// conservative (`default` vs. concrete collection names return `false` so
    /// both rules stay in the merged policy and `policyd` evaluates deny before
    /// allow).
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        if self.validate().is_err() {
            return false;
        }

        if self.partition != other.partition || !self.access.access_superset(other.access) {
            return false;
        }

        let collection_covered = self.collection == "*" || self.collection == other.collection;
        if !collection_covered {
            return false;
        }

        let attributes_covered = self.attributes.iter().all(|(key, self_pat)| {
            other
                .attributes
                .get(key)
                .is_some_and(|other_pat| pattern_covers(self_pat, other_pat))
        });
        if !attributes_covered {
            return false;
        }

        match (&self.label, &other.label) {
            (None, _) => true,
            (Some(self_label), Some(other_label)) => pattern_covers(self_label, other_label),
            (Some(_), None) => false,
        }
    }
}

fn pattern_covers(broader: &str, narrower: &str) -> bool {
    broader == narrower || (!contains_glob_syntax(narrower) && glob_matches(broader, narrower))
}

/// One allow or deny rule in the `secrets` policy section.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretRule {
    /// Durable secret target matched by this rule.
    #[serde(flatten)]
    pub target: SecretTarget,

    /// Optional human-readable annotation attached to the rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<Arc<str>>,
}

impl SecretRule {
    /// Construct a new rule from a target and comment.
    #[must_use]
    pub fn new(target: SecretTarget, comment: impl Into<Arc<str>>) -> Self {
        Self {
            target,
            comment: Some(comment.into()),
        }
    }

    /// Whether this rule matches runtime secret request `req`.
    #[must_use]
    pub fn matches(&self, req: &SecretRequest, attributed_package: bool) -> bool {
        self.target.matches(req, attributed_package)
    }

    /// Whether this rule matches borrowed wire secret request `req`.
    #[must_use]
    pub fn matches_wire(&self, req: &WireSecretRequest<'_>, attributed_package: bool) -> bool {
        self.target.matches_wire(req, attributed_package)
    }
}

/// Identity key of a [`SecretRule`] without access level, used for policy-file
/// upserts and rule deduplication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretRuleKey<'a> {
    /// Secret partition matched by the rule.
    pub partition: SecretPartition,

    /// Collection selector matched by the rule.
    pub collection: &'a str,

    /// Subset attribute patterns matched by the rule.
    pub attributes: &'a BTreeMap<String, String>,

    /// Optional item label pattern matched by the rule.
    pub label: Option<&'a str>,
}

/// The `secrets` policy section: ordered lists of allow and deny
/// [`SecretRule`]s governing freedesktop Secret Service access.
pub type SecretSection = super::RuleSection<SecretRule>;
