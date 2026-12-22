//! Policy store: network approval requests, waiting, and cancellation.

use std::{borrow::Cow, path::Path, sync::Arc, time::Duration};

use agent_sandbox_core::{
    CheckReply, ResolvedRequestContext, Verdict, VerdictSource, normalize_host,
};
use tokio::sync::oneshot;

use super::{
    Asks,
    pending::{
        CapHit, Joined, TOO_MANY_PENDING, VerdictExit, cached_verdict, record_verdict, send_each,
    },
    state::{PendingWaiter, ProxyCheckId, VerdictKey},
    types::{
        NetworkPending, NetworkWaiter, Pending, PendingRequest, PolicyDecisionState, PolicyStore,
        RuleAsk,
    },
};

/// How long a network verdict is cached after the first policy check for the
/// same hostname plus port (deduplicates multiple IPs from the same DNS
/// lookup).
const NETWORK_VERDICT_CACHE_TTL: Duration = Duration::from_secs(1);

struct NetworkRequestIdentity<'a> {
    host: &'a str,
    port: u16,
    cwd: Option<&'a Path>,
    home: Option<&'a Path>,
    project_root: Option<&'a Path>,
    sandbox_session_id: Option<&'a str>,
    package: Option<&'a str>,
}

impl NetworkRequestIdentity<'_> {
    fn matches(&self, pending: &Pending, net: &NetworkPending) -> bool {
        net.host == self.host
            && net.port == self.port
            && pending.cwd() == self.cwd
            && pending.home() == self.home
            && pending.project_root() == self.project_root
            && pending.sandbox_session_id() == self.sandbox_session_id
            && pending.package() == self.package
    }
}

struct NetworkWaitTarget<'a> {
    ctx: &'a ResolvedRequestContext,
    pending_id: &'a str,
    policy_host: String,
    port: u16,
    scheme: &'a str,
}

/// The connection a network prompt asks about.
pub struct NetworkAsk<'a> {
    pub host: &'a str,
    pub port: u16,
    pub scheme: &'a str,
    pub url: Cow<'a, str>,
    pub aliases: Vec<String>,
}

impl PolicyStore {
    pub(crate) async fn finish_network(
        &self,
        pending_id: &str,
        allowed: bool,
        source: VerdictSource,
        cache_key: VerdictKey<'_>,
    ) {
        let verdict = Verdict { allowed, source };
        let cache_key = cache_key.into_owned();
        let mut inner = self.inner.lock().await;
        if let Some(waiters) = inner.pending.waiters.remove(pending_id) {
            let senders = waiters.into_iter().filter_map(|waiter| match waiter {
                PendingWaiter::Network(w) => Some(w.tx),
                _ => None,
            });
            send_each(senders, CheckReply::from_verdict(verdict.clone()));
        }
        record_verdict(&mut inner.verdict_cache, cache_key, verdict);
    }

    pub(crate) async fn request_network_approval_with_aliases(
        &self,
        ask: NetworkAsk<'_>,
        ctx: &ResolvedRequestContext,
    ) -> CheckReply {
        self.request_network_approval_with_aliases_cancellable(ask, ctx, None, None)
            .await
    }

    pub(crate) async fn request_network_approval_with_aliases_cancellable(
        &self,
        ask: NetworkAsk<'_>,
        ctx: &ResolvedRequestContext,
        waiter: Option<ProxyCheckId>,
        cancel: Option<oneshot::Receiver<()>>,
    ) -> CheckReply {
        let NetworkAsk {
            host,
            port,
            scheme,
            url,
            aliases,
        } = ask;
        let policy_host = normalize_host(host);
        if self.policy_denied_normalized(&policy_host, port, ctx) {
            tracing::info!(%policy_host, port, "check deny (project policy)");
            return CheckReply::denied(VerdictSource::policy());
        }
        if let Some(verdict) = self
            .network_verdict_normalized(&policy_host, port, ctx, true)
            .await
        {
            return CheckReply::from_verdict(verdict);
        }
        if !self.args.interactive_approval {
            return CheckReply::denied(VerdictSource::Blocked);
        }
        let mut cancel = cancel;
        if ctx.paths.project_root().is_some() {
            let asked = self.ask_project_files(ctx, Asks::Any);
            match cancel.as_mut() {
                Some(cancel) => tokio::select! {
                    () = asked => {}
                    _ = cancel => {
                        self.drop_abandoned_questions().await;
                        return CheckReply::blocked("agent-sandbox: network check cancelled");
                    }
                },
                None => asked.await,
            }
            if self.policy_denied_normalized(&policy_host, port, ctx) {
                return CheckReply::denied(VerdictSource::policy());
            }
            if let Some(verdict) = self
                .network_verdict_normalized(&policy_host, port, ctx, true)
                .await
            {
                return CheckReply::from_verdict(verdict);
            }
        }

        let cache_key = VerdictKey::network(ctx, &policy_host, port);
        let cached = cached_verdict(
            &self.inner.lock().await.verdict_cache,
            &cache_key,
            NETWORK_VERDICT_CACHE_TTL,
        );
        if let Some(verdict) = cached {
            return CheckReply::from_verdict(verdict);
        }

        let guard = match self.acquire_prompt_guard(ctx, "network").await {
            Ok(guard) => guard,
            Err(message) => return CheckReply::blocked(message),
        };
        let identity = NetworkRequestIdentity {
            host: &policy_host,
            port,
            cwd: ctx.paths.cwd(),
            home: ctx.paths.home(),
            project_root: ctx.paths.project_root(),
            sandbox_session_id: ctx.sandbox_session_id.as_deref(),
            package: ctx.package.as_deref(),
        };
        let (tx, rx) = oneshot::channel();
        let joined = {
            let mut inner = self.inner.lock().await;
            if let Some(proxy) = &waiter
                && inner.pending.waiters.values().flatten().any(|entry| {
                    matches!(entry, PendingWaiter::Network(w) if w.proxy.as_ref() == Some(proxy))
                })
            {
                return CheckReply::blocked(
                    "agent-sandbox: duplicate in-flight network request ID",
                );
            }
            inner.pending.join_or_create(
                PendingWaiter::Network(NetworkWaiter { proxy: waiter, tx }),
                &guard.slot,
                "net",
                url,
                |p, _| {
                    matches!(
                        &p.request,
                        PendingRequest::Rule { ask: RuleAsk::Network(net), .. }
                            if identity.matches(p, net)
                    )
                },
                |url| PendingRequest::Rule {
                    ctx: Arc::new(ctx.clone()),
                    ask: RuleAsk::Network(NetworkPending {
                        host: policy_host.clone(),
                        port,
                        scheme: scheme.to_owned(),
                        url: url.into_owned(),
                        aliases: agent_sandbox_core::hosts::sanitize_aliases(aliases),
                    }),
                },
            )
        };
        let Joined { pending, queued } = match joined {
            Ok(joined) => joined,
            Err(CapHit::Waiters) => {
                return CheckReply::blocked(
                    "agent-sandbox: too many waiters for one network approval",
                );
            }
            Err(CapHit::Pendings) => return CheckReply::blocked(TOO_MANY_PENDING),
        };
        if queued {
            Self::audit("pending", Some(&policy_host), Some(port), scheme);
            self.announce(&pending, ctx).await;
        }
        let reply = self
            .await_network_verdict(
                NetworkWaitTarget {
                    ctx,
                    pending_id: &pending.id,
                    policy_host,
                    port,
                    scheme,
                },
                rx,
                cancel,
                waiter,
            )
            .await;
        guard.release().await;
        reply
    }

    fn remove_network_waiter_locked(
        inner: &mut PolicyDecisionState,
        pending_id: &str,
        proxy: Option<&ProxyCheckId>,
    ) -> Vec<oneshot::Sender<CheckReply>> {
        let Some(waiters) = inner.pending.waiters.get_mut(pending_id) else {
            return Vec::new();
        };
        let mut canceled = Vec::new();
        if let Some(proxy) = proxy {
            if let Some(index) = waiters.iter().position(
                |w| matches!(w, PendingWaiter::Network(n) if n.proxy.as_ref() == Some(proxy)),
            ) && let PendingWaiter::Network(n) = waiters.remove(index)
            {
                canceled.push(n.tx);
            }
            if waiters.is_empty() {
                inner.pending.abandon(pending_id);
            }
        } else {
            for w in std::mem::take(waiters) {
                if let PendingWaiter::Network(n) = w {
                    canceled.push(n.tx);
                }
            }
            inner.pending.abandon(pending_id);
        }
        canceled
    }

    async fn release_network_wait(
        &self,
        target: &NetworkWaitTarget<'_>,
        proxy: Option<&ProxyCheckId>,
        cache_blocked: bool,
        message: &str,
    ) -> bool {
        let (canceled, last) = {
            let mut inner = self.inner.lock().await;
            let canceled = Self::remove_network_waiter_locked(&mut inner, target.pending_id, proxy);
            let last = !inner.pending.waiters.contains_key(target.pending_id);
            if cache_blocked && last {
                record_verdict(
                    &mut inner.verdict_cache,
                    VerdictKey::network(target.ctx, &target.policy_host, target.port).into_owned(),
                    Verdict::denied(VerdictSource::Blocked),
                );
            }
            drop(inner);
            (canceled, last)
        };
        for tx in canceled {
            let _ = tx.send(CheckReply::blocked(message));
        }
        last
    }

    async fn await_network_verdict(
        &self,
        target: NetworkWaitTarget<'_>,
        rx: oneshot::Receiver<CheckReply>,
        cancel: Option<oneshot::Receiver<()>>,
        proxy: Option<ProxyCheckId>,
    ) -> CheckReply {
        let cancelled = async {
            match cancel {
                Some(cancel) => {
                    let _ = cancel.await;
                }
                None => std::future::pending().await,
            }
        };
        match self
            .wait_for_verdict_or(target.ctx, target.pending_id, rx, cancelled, |_| {})
            .await
        {
            Ok(reply) => reply,
            Err(VerdictExit::NoUi) => {
                let last = self
                    .release_network_wait(
                        &target,
                        proxy.as_ref(),
                        true,
                        "agent-sandbox: no policy UI registered",
                    )
                    .await;
                tracing::warn!(host = %target.policy_host, port = target.port, last, "network approval blocked (no policy UI)");
                CheckReply::blocked(
                    "agent-sandbox: no policy UI registered (agent-sandbox-ui or auto-spawn)",
                )
            }
            Err(VerdictExit::ChannelClosed) => CheckReply::denied(VerdictSource::Blocked),
            Err(VerdictExit::Timeout) => {
                let last = self
                    .release_network_wait(
                        &target,
                        proxy.as_ref(),
                        true,
                        "agent-sandbox: network approval timed out",
                    )
                    .await;
                Self::audit(
                    "timeout",
                    Some(&target.policy_host),
                    Some(target.port),
                    target.scheme,
                );
                tracing::warn!(host = %target.policy_host, port = target.port, last, "network approval timed out");
                CheckReply::blocked(
                    "agent-sandbox: network approval timed out (no response from policy UI)",
                )
            }
            Err(VerdictExit::Cancelled(())) => {
                self.release_network_wait(
                    &target,
                    proxy.as_ref(),
                    false,
                    "agent-sandbox: network check cancelled",
                )
                .await;
                CheckReply::blocked("agent-sandbox: network check cancelled")
            }
        }
    }
}
