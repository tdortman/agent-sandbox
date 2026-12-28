//! Policy store: the decided verdict of every capability kind.
//!
//! A request is decided by the verdict ladder: merged policy deny, Session
//! runtime decision deny, Session runtime decision allow, merged policy
//! allow. Resource, D-Bus, secret and sudo requests run exactly that ladder.
//! Network and filesystem requests have steps of their own between the
//! rungs, so they share the session step and spell out the rest.

use std::{cell::LazyCell, path::Path};

use agent_sandbox_core::{
    ApprovalScope, DbusTarget, FileAccess, InodeIdentity, NetworkRuleKey, ResolvedRequestContext,
    ResourceAccess, ResourceKind, ResourceRuleKey, SecretRequest, SecretTarget, SudoRule, Verdict,
    VerdictSource, host_pattern_matches, normalize_host_cow, with_canonical_memo,
};

use super::{
    PolicyStore,
    access::{
        filesystem_rules_match_allow, is_sandbox_infrastructure_path, project_roots_for_allow,
    },
    decisions::DecisionAction,
    state::{SessionBuckets, SessionState},
    types::{DenyFingerprint, DenyInodeCache},
};

/// A capability kind's share of the session step: which buckets hold its
/// Session runtime decisions and whether one bucket entry covers the request.
struct SessionRules<K, D, A> {
    bucket: fn(&mut SessionState) -> SessionBuckets<'_, K>,
    denies: D,
    allows: A,
}

/// Verdict of a Session runtime decision. A session deny reports as policy.
const fn session_verdict(action: DecisionAction) -> Verdict {
    match action {
        DecisionAction::Deny => Verdict::denied(VerdictSource::policy()),
        DecisionAction::Approve => Verdict::allowed(VerdictSource::Scope(ApprovalScope::Session)),
    }
}

pub(super) fn policy_allow_verdict(comment: Option<&std::sync::Arc<str>>) -> Verdict {
    comment.filter(|c| !c.is_empty()).map_or_else(
        || Verdict::allowed(VerdictSource::policy()),
        |c| Verdict::allowed(VerdictSource::policy_with_comment(std::sync::Arc::clone(c))),
    )
}

impl PolicyStore {
    /// Run `read` on a kind's session buckets and the ids of the sessions a
    /// request routes to. One state lock spans the routing and the read.
    async fn read_session<K, T>(
        &self,
        ctx: &ResolvedRequestContext,
        bucket: fn(&mut SessionState) -> SessionBuckets<'_, K>,
        read: impl FnOnce(&SessionBuckets<'_, K>, &[&str]) -> T + Send,
    ) -> T {
        let mut guard = self.inner.lock().await;
        let inner = &mut *guard;
        let session_ids =
            Self::deciding_ui_session_ids(&inner.ui_clients, &inner.ui_context_by_session, ctx);
        let mut inline: [&str; 8] = [""; 8];
        let mut count = 0;
        let mut heap: Vec<&str> = Vec::new();
        for id in session_ids {
            if !heap.is_empty() {
                heap.push(id);
            } else if count < inline.len() {
                inline[count] = id;
                count += 1;
            } else {
                heap = Vec::with_capacity(inline.len() + 4);
                heap.extend_from_slice(&inline);
                heap.push(id);
            }
        }
        let ids = if heap.is_empty() {
            &inline[..count]
        } else {
            heap.as_slice()
        };
        let value = read(&bucket(&mut inner.session), ids);
        drop(guard);
        value
    }

    /// The Session runtime decision covering a request.
    async fn session_decision<K>(
        &self,
        ctx: &ResolvedRequestContext,
        rules: SessionRules<K, impl Fn(&K) -> bool + Send, impl Fn(&K) -> bool + Send>,
    ) -> Option<DecisionAction> {
        self.read_session(ctx, rules.bucket, move |buckets, session_ids| {
            buckets.decision(&session_ids.iter().copied(), rules.denies, rules.allows)
        })
        .await
    }

    /// The verdict ladder: policy deny, session deny, session allow, policy
    /// allow. `policy` is the kind's verdict from one merged-policy snapshot.
    async fn decided_verdict<K>(
        &self,
        ctx: &ResolvedRequestContext,
        policy: Option<Verdict>,
        rules: SessionRules<K, impl Fn(&K) -> bool + Send, impl Fn(&K) -> bool + Send>,
    ) -> Option<Verdict> {
        if policy.as_ref().is_some_and(|verdict| !verdict.allowed) {
            return policy;
        }

        self.session_decision(ctx, rules)
            .await
            .map(session_verdict)
            .or(policy)
    }

    pub(crate) async fn network_verdict(
        &self,
        host: &str,
        port: u16,
        ctx: &ResolvedRequestContext,
        consume_once: bool,
    ) -> Option<Verdict> {
        self.network_verdict_normalized(&normalize_host_cow(host), port, ctx, consume_once)
            .await
    }

    /// [`Self::network_verdict`] for a `host` that `normalize_host_cow` already
    /// returned.
    pub(crate) async fn network_verdict_normalized(
        &self,
        host: &str,
        port: u16,
        ctx: &ResolvedRequestContext,
        consume_once: bool,
    ) -> Option<Verdict> {
        // One fresh policy snapshot keeps deny and allow on the same revision.
        let merged = self.merged_for_worker(ctx);

        if merged.custody_failed
            || merged
                .network
                .direct
                .deny
                .iter()
                .any(|rule| rule.port == port && host_pattern_matches(&rule.host, host))
        {
            return Some(Verdict::denied(VerdictSource::policy()));
        }

        let covers =
            |rule: &NetworkRuleKey| rule.port == port && host_pattern_matches(&rule.host, host);

        let session = self
            .session_decision(ctx, SessionRules {
                bucket: SessionState::network_buckets,
                denies: covers,
                allows: covers,
            })
            .await;

        if session == Some(DecisionAction::Deny) {
            return Some(session_verdict(DecisionAction::Deny));
        }

        if self.once_allowed(host, port, ctx, consume_once).await {
            return Some(Verdict::allowed(VerdictSource::Scope(ApprovalScope::Once)));
        }

        if let Some(action) = session {
            return Some(session_verdict(action));
        }

        merged
            .network
            .direct
            .allow
            .iter()
            .find(|rule| host_pattern_matches(&rule.host, host) && rule.port == port)
            .map(|rule| policy_allow_verdict(rule.comment.as_ref()))
    }

    /// Evaluate static allow/deny sources for an already-normalized `access`.
    pub(crate) async fn filesystem_allow_source(
        &self,
        path: &Path,
        access: FileAccess,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        if let Some(verdict) = self.session_export_verdict(path, access, ctx) {
            return Some(verdict);
        }

        if is_sandbox_infrastructure_path(path) {
            return Some(Verdict::allowed(VerdictSource::Infrastructure));
        }

        let project_root = ctx.paths.project_root();
        let home = ctx.paths.home();

        enum RuleGrant {
            Allowed,
            Unmatched,
        }

        /// What the path rules and cached deny-inode check decide.
        enum RuleMatch {
            Denied,
            NotDenied {
                grant: RuleGrant,
                cached: Option<std::sync::Arc<DenyInodeCache>>,
                fingerprint: Option<Vec<DenyFingerprint>>,
            },
        }

        let caches = self.snapshot_deny_inode_caches().await;

        // One memo spans the load, every match, and the in-place deny-inode
        // fingerprint check, so rule paths resolved while expanding the layers
        // are not resolved again.
        let rules = Self::blocking(|| {
            with_canonical_memo(|| {
                let merged = self.merged_for(ctx);

                if merged.custody_failed
                    || merged
                        .filesystem
                        .deny
                        .iter()
                        .any(|rule| rule.matches(path, access, project_root))
                {
                    return RuleMatch::Denied;
                }

                let grant = if filesystem_rules_match_allow(
                    &merged.filesystem.allow,
                    path,
                    access,
                    project_root,
                ) {
                    RuleGrant::Allowed
                } else {
                    RuleGrant::Unmatched
                };

                let cached = caches.iter().find_map(|cache| {
                    let cache = cache.as_ref()?;
                    Self::fingerprint_matches(cache, &merged, home, project_root)
                        .then(|| std::sync::Arc::clone(cache))
                });
                let fingerprint = if cached.is_none() {
                    Some(Self::deny_fingerprint(&merged, home, project_root))
                } else {
                    None
                };

                RuleMatch::NotDenied {
                    grant,
                    cached,
                    fingerprint,
                }
            })
        });

        let RuleMatch::NotDenied {
            grant,
            cached,
            fingerprint,
        } = rules
        else {
            return Some(Verdict::denied(VerdictSource::policy()));
        };

        let identity = InodeIdentity::of_entry(path);
        let inode_denied = if let Some(cache) = cached {
            identity.is_some_and(|id| Self::is_denied_by_inode(id, access, &cache))
        } else {
            self.with_deny_inode_cache(fingerprint.unwrap_or_default(), |cache| {
                identity.is_some_and(|id| Self::is_denied_by_inode(id, access, cache))
            })
            .await
        };
        if inode_denied {
            return Some(Verdict::denied(VerdictSource::policy()));
        }

        let session = self
            .read_session(
                ctx,
                SessionState::filesystem_buckets,
                |buckets, session_ids| {
                    let roots = LazyCell::new(|| project_roots_for_allow(project_root, path));

                    let by_path = buckets.decision(
                        &session_ids.iter().copied(),
                        |entry| entry.matches(path, access, project_root),
                        |entry| {
                            if roots.is_empty() {
                                entry.matches(path, access, None)
                            } else {
                                roots
                                    .iter()
                                    .any(|root| entry.matches(path, access, Some(root)))
                            }
                        },
                    );

                    // A hard link to an approved path is the same inode, so
                    // the approval covers it. Inodes are compared only once
                    // no entry matched by path; denies are already read.
                    by_path.or_else(|| {
                        let identity = InodeIdentity::of_entry(path)?;

                        buckets.decision(
                            &session_ids.iter().copied(),
                            |_| false,
                            |entry| {
                                entry.access.covers(access)
                                    && InodeIdentity::from_path(&entry.path) == Some(identity)
                            },
                        )
                    })
                },
            )
            .await;

        if let Some(action) = session {
            return Some(session_verdict(action));
        }

        if self.static_filesystem_allowed(path, access, ctx).await {
            return Some(Verdict::allowed(VerdictSource::Static));
        }

        if matches!(grant, RuleGrant::Allowed) {
            return Some(Verdict::allowed(VerdictSource::policy()));
        }

        None
    }

    pub(crate) async fn resource_allow_source(
        &self,
        kind: ResourceKind,
        path: &Path,
        access: ResourceAccess,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let merged = self.merged_for_worker(ctx);

        let policy = if merged.custody_failed
            || self
                .resource_denied_by(&merged, kind, path, access, ctx)
                .await
        {
            Some(Verdict::denied(VerdictSource::policy()))
        } else {
            merged
                .resources
                .allow
                .iter()
                .any(|rule| rule.matches(kind, path, access, ctx.paths.project_root()))
                .then_some(Verdict::allowed(VerdictSource::policy()))
        };

        let covers = |entry: &ResourceRuleKey| entry.matches(kind, path, access, None);

        self.decided_verdict(ctx, policy, SessionRules {
            bucket: SessionState::resource_buckets,
            denies: covers,
            allows: covers,
        })
        .await
    }

    pub(crate) fn dbus_verdict(
        &self,
        target: &DbusTarget,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let merged = self.merged_for_worker(ctx);

        if merged.custody_failed || merged.dbus.deny.iter().any(|rule| rule.matches(target)) {
            return Some(Verdict::denied(VerdictSource::policy()));
        }

        merged
            .dbus
            .allow
            .iter()
            .find(|rule| rule.matches(target))
            .map(|rule| policy_allow_verdict(rule.comment.as_ref()))
    }

    pub(crate) fn dbus_verdict_wire(
        &self,
        target: &agent_sandbox_core::WireDbusTarget<'_>,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let merged = self.merged_for_worker(ctx);

        if merged.custody_failed
            || merged
                .dbus
                .deny
                .iter()
                .any(|rule| rule.matches_wire(target))
        {
            return Some(Verdict::denied(VerdictSource::policy()));
        }

        merged
            .dbus
            .allow
            .iter()
            .find(|rule| rule.matches_wire(target))
            .map(|rule| policy_allow_verdict(rule.comment.as_ref()))
    }

    /// Verdict the declarative and session rules give a borrowed wire D-Bus
    /// target, or `None` when the target needs a prompt. Denies win over
    /// allows.
    pub(crate) async fn dbus_decided_verdict_wire(
        &self,
        target: &agent_sandbox_core::WireDbusTarget<'_>,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let covers = |entry: &DbusTarget| entry.matches_wire(target);

        self.decided_verdict(ctx, self.dbus_verdict_wire(target, ctx), SessionRules {
            bucket: SessionState::dbus_buckets,
            denies: covers,
            allows: covers,
        })
        .await
    }

    /// Verdict the declarative and session rules give a D-Bus target, or
    /// `None` when the target needs a prompt. Denies win over allows.
    pub(crate) async fn dbus_decided_verdict(
        &self,
        target: &DbusTarget,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let covers = |entry: &DbusTarget| entry.matches_request(target);

        self.decided_verdict(ctx, self.dbus_verdict(target, ctx), SessionRules {
            bucket: SessionState::dbus_buckets,
            denies: covers,
            allows: covers,
        })
        .await
    }

    pub(crate) async fn secret_decided_verdict_wire(
        &self,
        request: &agent_sandbox_core::WireSecretRequest<'_>,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let attributed_package = ctx.package.is_some();
        let policy = Self::blocking(|| self.secret_verdict_wire(request, ctx));
        self.decided_verdict(ctx, policy, SessionRules {
            bucket: SessionState::secret_buckets,
            denies: |rule: &SecretTarget| {
                rule.validate().is_ok() && rule.matches_wire(request, attributed_package)
            },
            allows: |rule: &SecretTarget| {
                rule.validate_for_allow().is_ok() && rule.matches_wire(request, attributed_package)
            },
        })
        .await
    }

    /// Verdict the merged file policy layers and session buckets give a
    /// runtime secret request, or `None` when undecided. Denies win over
    /// allows.
    pub(crate) async fn secret_decided_verdict(
        &self,
        request: &SecretRequest,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let attributed_package = ctx.package.is_some();
        let policy = Self::blocking(|| self.secret_verdict(request, ctx));

        self.decided_verdict(ctx, policy, SessionRules {
            bucket: SessionState::secret_buckets,
            denies: |target: &SecretTarget| {
                target.validate().is_ok() && target.matches(request, attributed_package)
            },
            allows: |target: &SecretTarget| {
                target.validate_for_allow().is_ok() && target.matches(request, attributed_package)
            },
        })
        .await
    }

    /// Verdict the merged policy layers and session buckets give an
    /// elevation argv, or `None` when it needs a prompt. Denies win over
    /// allows.
    pub(crate) async fn sudo_decided_verdict(
        &self,
        argv: &[String],
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        let merged = self.merged_for_worker(ctx);
        let policy = if merged.custody_failed
            || merged
                .sudo
                .deny
                .iter()
                .any(|r| SudoRule::argv_denies(&r.argv, argv))
        {
            Some(Verdict::denied(VerdictSource::policy()))
        } else {
            merged
                .sudo
                .allow
                .iter()
                .any(|r| SudoRule::argv_allows(&r.argv, argv))
                .then_some(Verdict::allowed(VerdictSource::policy()))
        };
        self.decided_verdict(ctx, policy, SessionRules {
            bucket: SessionState::sudo_buckets,
            denies: |entry: &Vec<String>| SudoRule::argv_denies(entry, argv),
            allows: |entry: &Vec<String>| SudoRule::argv_allows(entry, argv),
        })
        .await
    }
}
