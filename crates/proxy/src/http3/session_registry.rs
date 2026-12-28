//! Registry of policy-approved HTTP/3 session identities, with the leases
//! that pin one identity to each downstream stream.

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::Arc,
};

use agent_sandbox_core::HttpRequest;
use h3::quic::StreamId;
use tokio::sync::Mutex;

use crate::{
    http3::{
        BoxError,
        session::{self, SessionKey, SessionProtocol},
    },
    semantic::SemanticRequest,
};

/// One policy approval waiting to be published for its streams.
pub(super) struct SessionBinding {
    pub(super) key: Arc<SessionKey>,
    pub(super) normalized: Arc<HttpRequest>,
    pub(super) downstream_stream_id: StreamId,
    pub(super) upstream_stream_id: StreamId,
}

struct ApprovedSession {
    normalized: Arc<HttpRequest>,
}

/// Leases and approvals share one lock so a lease can never outlive, or be
/// published without, the approval it pins.
#[derive(Default)]
struct RegistryInner {
    leases: HashMap<StreamId, Arc<SessionKey>>,
    approvals: HashMap<Arc<SessionKey>, ApprovedSession>,
}

impl RegistryInner {
    fn reserve(
        &mut self,
        downstream_stream_id: StreamId,
        key: &Arc<SessionKey>,
    ) -> Result<(), BoxError> {
        match self.leases.entry(downstream_stream_id) {
            Entry::Occupied(lease) if lease.get() != key => {
                Err("HTTP/3 session identity changed during reconnect".into())
            }
            Entry::Occupied(_) => Ok(()),
            Entry::Vacant(lease) => {
                lease.insert(Arc::clone(key));
                Ok(())
            }
        }
    }
}

#[derive(Default)]
pub(super) struct SessionRegistry {
    inner: Mutex<RegistryInner>,
}

impl SessionRegistry {
    pub(super) async fn reserve(
        &self,
        downstream_stream_id: StreamId,
        key: &Arc<SessionKey>,
    ) -> Result<(), BoxError> {
        self.inner.lock().await.reserve(downstream_stream_id, key)
    }

    pub(super) async fn validate(
        &self,
        downstream_stream_id: StreamId,
        key: &SessionKey,
    ) -> Result<(), BoxError> {
        let valid = self
            .inner
            .lock()
            .await
            .leases
            .get(&downstream_stream_id)
            .is_some_and(|lease| **lease == *key);

        if valid {
            Ok(())
        } else {
            Err("HTTP/3 session identity changed during reconnect".into())
        }
    }

    pub(super) async fn approved(
        &self,
        semantic: &SemanticRequest,
        protocol: SessionProtocol,
        attribution: &agent_sandbox_core::AttributionToken,
    ) -> Option<Arc<HttpRequest>> {
        let req = semantic.sessionless_policy_request();
        let mut target_buf = agent_sandbox_core::StackBuf::<512>::new();
        use std::fmt::Write as _;
        let owned_target;
        let target_str = if write!(&mut target_buf, "{}", req.url).is_ok()
            && let Ok(s) = target_buf.as_str()
        {
            s
        } else {
            owned_target = req.url.to_string();
            owned_target.as_str()
        };
        let mut origin_buf = agent_sandbox_core::StackBuf::<260>::new();
        let origin = semantic.write_canonical_authority(&mut origin_buf);

        let inner = self.inner.lock().await;
        inner
            .approvals
            .iter()
            .find(|(key, _)| {
                key.protocol == protocol
                    && key.origin == origin
                    && key.target == target_str
                    && &key.attribution == attribution
            })
            .map(|(_, approved)| Arc::clone(&approved.normalized))
    }

    pub(super) async fn set(&self, binding: SessionBinding) -> Result<(), BoxError> {
        // Only client-initiated bidirectional streams can carry datagrams.
        session::quarter_stream_id(binding.downstream_stream_id)?;
        session::quarter_stream_id(binding.upstream_stream_id)?;

        let mut inner = self.inner.lock().await;
        inner.reserve(binding.downstream_stream_id, &binding.key)?;
        inner.approvals.insert(binding.key, ApprovedSession {
            normalized: binding.normalized,
        });
        drop(inner);

        Ok(())
    }

    pub(super) async fn remove(&self, downstream_stream_id: StreamId) {
        let mut inner = self.inner.lock().await;

        if let Some(key) = inner.leases.remove(&downstream_stream_id)
            && !inner.leases.values().any(|lease| *lease == key)
        {
            inner.approvals.remove(&key);
        }
    }
}

pub(super) fn session_key(
    semantic: &SemanticRequest,
    normalized: &agent_sandbox_core::HttpRequest,
    protocol: SessionProtocol,
    attribution: agent_sandbox_core::AttributionToken,
) -> Arc<SessionKey> {
    Arc::new(SessionKey {
        origin: semantic.canonical_authority_string(),
        target: normalized.url.to_string(),
        protocol,
        attribution,
    })
}
