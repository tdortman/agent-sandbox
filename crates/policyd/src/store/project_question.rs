//! Asking the user whether to use a project policy file.
//!
//! A request that no rule decides first asks about the project layers of its
//! context that are not yet known, then is judged again. One question per
//! layer is on the board at a time, however many requests wait on it.

use std::{path::PathBuf, sync::Arc};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, PolicyListing, ResolvedRequestContext, RpcReply, SimpleOkReply,
    SudoRule,
    merge_policy::{load_policy_stamped, parse_policy},
};
use tokio::sync::oneshot;

use super::{
    PolicyStore,
    decisions::DecisionAction,
    pending::{CapHit, Decided, Decision, Joined, VerdictExit, send_each},
    project_listing::{harmless, listing},
    project_trust::{Digest, FileKey, digest, has_grants, layer_key, read_project_file},
    prompt_queue::{ScopeKey, scope_of},
    state::PendingWaiter,
    types::PendingRequest,
};
use crate::error::PolicydError;

/// A project policy file as it was read for one question.
pub struct ProjectFile {
    key: FileKey,
    pub(super) path: PathBuf,
    sha256: Digest,
    sudo: Vec<SudoRule>,
    /// What the file allows, as shown to the user.
    pub(super) listing: PolicyListing,
}

/// How a question ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAnswer {
    /// The file is known from now on.
    Allowed,
    /// Refused, closed or timed out.
    Refused,
    /// The file changed while the question was open.
    Changed,
    /// The request could not wait on the question.
    NotAsked,
}

/// Which unknown files a request is stopped by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    Any,
    /// Only files with remote destinations or SSH keys, which the SSH broker
    /// reads before any request a rule could decide.
    Remote,
}

impl PolicyStore {
    /// The first project layer of `ctx` whose file the user still has to
    /// answer for in `session`.
    fn unknown_project_file(
        &self,
        ctx: &ResolvedRequestContext,
        session: &ScopeKey,
        asks: Asks,
    ) -> Option<ProjectFile> {
        let sources = self.file_policy_sources(ctx);
        let packages = [None, ctx.package.as_deref()];

        for (path, package) in sources.into_iter().skip(4).zip(packages) {
            let (Some(path), Some(key)) = (path, layer_key(ctx, package)) else {
                continue;
            };
            if self.project_trust.is_declined(session, &key) || self.project_trust.knows(&key) {
                continue;
            }
            // Loading first lets the loader finish rewriting a legacy file.
            let loaded = load_policy_stamped(&path, ctx.paths.home(), Some(&key.project_root));
            if !has_grants(&loaded.policy) {
                continue;
            }
            let read = read_project_file(&path, &key.project_root)
                .and_then(|text| parse_policy(&text).map(|policy| (digest(&text), policy)));
            let (sha256, policy) = match read {
                Ok(read) => read,
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "cannot read project policy");
                    continue;
                }
            };
            if !has_grants(&policy)
                || self.project_trust.knows_content(&key, &sha256)
                || (asks == Asks::Remote
                    && policy.remote_hosts.is_empty()
                    && policy.ssh_keys.allow.is_empty())
            {
                continue;
            }
            let shown = listing(&policy, ctx.paths.home(), &key.project_root);
            return Some(ProjectFile {
                key,
                path,
                sha256,
                sudo: policy.sudo.allow.clone(),
                listing: shown,
            });
        }
        None
    }

    /// Ask about every unknown project file `ctx` is judged under, one at a
    /// time, and wait for the answers. Nothing is asked with interactive
    /// approval off.
    pub(crate) async fn ask_project_files(&self, ctx: &ResolvedRequestContext, asks: Asks) {
        if !self.args.interactive_approval || ctx.paths.project_root().is_none() {
            return;
        }
        let session = ctx.sandbox_session_id.as_ref().map_or_else(
            || scope_of(ctx),
            |id| ScopeKey::Session(id.as_ref().to_owned()),
        );

        while let Some(file) = Self::blocking(|| self.unknown_project_file(ctx, &session, asks)) {
            let key = file.key.clone();
            match self.ask_project_file(ctx, file).await {
                TrustAnswer::Allowed | TrustAnswer::Changed => {}
                TrustAnswer::Refused => self.project_trust.decline(session.clone(), key),
                TrustAnswer::NotAsked => return,
            }
        }
    }

    /// Join the question about `file`, or raise it, and wait for its answer.
    async fn ask_project_file(
        &self,
        ctx: &ResolvedRequestContext,
        file: ProjectFile,
    ) -> TrustAnswer {
        let guard = match self.acquire_prompt_guard(ctx, "project policy").await {
            Ok(guard) => guard,
            Err(message) => {
                tracing::warn!(message);
                return TrustAnswer::NotAsked;
            }
        };
        let (tx, rx) = oneshot::channel();
        let joined = self.inner.lock().await.pending.join_or_create(
            PendingWaiter::Trust(tx),
            &guard.slot,
            "policy",
            file,
            |pending, file| {
                matches!(&pending.request,
                    PendingRequest::ProjectFile { file: asked, .. } if asked.key == file.key)
            },
            |file| PendingRequest::ProjectFile {
                ctx: Arc::new(ctx.clone()),
                file: Arc::new(file),
            },
        );
        let Joined { pending, queued } = match joined {
            Ok(joined) => joined,
            Err(CapHit::Waiters | CapHit::Pendings) => {
                guard.release().await;
                return TrustAnswer::NotAsked;
            }
        };
        // Every waiter follows the request that raised the question: its UI
        // is the one that shows it.
        let PendingRequest::ProjectFile {
            ctx: asked_in,
            file,
        } = &pending.request
        else {
            guard.release().await;
            return TrustAnswer::NotAsked;
        };
        if queued {
            tracing::info!(
                pending_id = %pending.id,
                path = %harmless(&file.path.display().to_string()),
                "waiting for the user to allow a project policy file; see \
                 `agent-sandbox-approve pending`"
            );
            self.announce(&pending, asked_in).await;
        }
        let answer = match self.wait_for_verdict(asked_in, &pending.id, rx).await {
            Ok(answer) => answer,
            Err(VerdictExit::ChannelClosed) => TrustAnswer::Refused,
            Err(VerdictExit::NoUi | VerdictExit::Timeout) => {
                self.inner.lock().await.pending.leave_closed(&pending.id);
                tracing::warn!(
                    path = %harmless(&file.path.display().to_string()),
                    "nobody answered: the project policy stays unused for this session. Run \
                     agent-sandbox-ui, or answer a new session's request with \
                     `agent-sandbox-approve`"
                );
                TrustAnswer::Refused
            }
        };
        guard.release().await;
        answer
    }

    /// Withdraw questions whose requests all gave up waiting.
    pub(super) async fn drop_abandoned_questions(&self) {
        let mut inner = self.inner.lock().await;
        let questions: Vec<std::sync::Arc<str>> = inner
            .pending
            .pending
            .values()
            .filter(|pending| matches!(pending.request, PendingRequest::ProjectFile { .. }))
            .map(|pending| std::sync::Arc::clone(&pending.id))
            .collect();
        for id in questions {
            inner.pending.leave_closed(&id);
        }
    }

    /// Make every cached answer and exported rule reflect the trust state.
    async fn project_trust_changed(&self) {
        self.merged_cache.clear();
        self.inner.lock().await.verdict_cache.clear();
        if let Err(error) = self.revoke_network_grants() {
            tracing::warn!(%error, "cannot revoke network grants");
        }
        Self::blocking(|| self.export_session_filesystems());
    }

    /// Apply a decision to a taken project file question.
    pub(super) async fn decide_project_file(
        &self,
        pending_id: &str,
        file: &ProjectFile,
        decision: Decision,
        named: Option<ApprovalTarget>,
    ) -> Decided {
        if named.is_some() || decision.scope != ApprovalScope::Once {
            return Decided::PutBack(PolicydError::InvalidDecisionTarget.into());
        }
        let path = harmless(&file.path.display().to_string());
        let detail = format!("id={pending_id} project_policy={path}");
        let ok = RpcReply::Simple(SimpleOkReply::OK);

        let (answer, reply) = if decision.action == DecisionAction::Deny {
            (TrustAnswer::Refused, ok)
        } else {
            let current = Self::blocking(|| {
                read_project_file(&file.path, &file.key.project_root).map(|text| digest(&text))
            });
            if current.is_ok_and(|current| current == file.sha256) {
                let recorded =
                    Self::blocking(|| self.project_trust.allow(&file.key, file.sha256, &file.sudo));
                if let Err(error) = recorded {
                    return Decided::PutBack(PolicydError::from(error).into());
                }
                self.project_trust_changed().await;
                (TrustAnswer::Allowed, ok)
            } else {
                let changed = std::io::Error::other(format!(
                    "{path} changed while the question was open; it is asked again"
                ));
                (TrustAnswer::Changed, PolicydError::from(changed).into())
            }
        };
        Self::audit(decision.action.audit_verb(), None, None, &detail);

        let waiters = self.inner.lock().await.pending.waiters.remove(pending_id);
        let senders = waiters
            .into_iter()
            .flatten()
            .filter_map(|waiter| match waiter {
                PendingWaiter::Trust(tx) => Some(tx),
                _ => None,
            });
        send_each(senders, answer);
        if answer == TrustAnswer::Allowed {
            self.settle_covered_pendings().await;
        }
        Decided::Done(reply)
    }
}
