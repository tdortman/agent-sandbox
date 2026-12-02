use super::*;

#[derive(Debug, Default)]
pub struct PolicyEvents {
    pub claims: Vec<ClaimEvent>,
    pub checks: Vec<HttpRequest>,
    pub decisions: Vec<bool>,
    pub cancellations: Vec<agent_sandbox_core::ProxyRequestId>,
    pub rebinds: Vec<agent_sandbox_core::NetworkFlowKey>,
    pub releases: Vec<FlowRelease>,
}

/// How the fake answers a decision generation subscription.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GenerationMode {
    /// Close the connection without a reply, as a policyd that does not
    /// know the request would.
    #[default]
    Unsupported,

    /// Answer with an error reply, as an older policyd does.
    Refused,

    /// Publish a generation that [`FakePolicy::bump_generation`] advances.
    /// Flows get distinct attribution tokens, as policyd's do.
    Published,
}

/// The generation the fake publishes and the subscriptions it serves.
struct GenerationFeed {
    value: watch::Sender<u64>,
    /// Whether a new subscription is served; closed while the test holds
    /// the subscription down.
    available: AtomicBool,
    /// Ticks to end every live subscription.
    cut: watch::Sender<u64>,
    /// Subscriptions served so far.
    served: AtomicUsize,
}

/// How many connections the real policyd admits for the proxy's user; it
/// answers the rest with an error and closes them.
const MAX_CONNECTIONS: usize = 64;

pub struct FakePolicy {
    pub socket: PathBuf,
    pub events: Arc<Mutex<PolicyEvents>>,
    /// Connections refused for exceeding [`MAX_CONNECTIONS`].
    pub refused_connections: Arc<AtomicUsize>,
    release_gate: Arc<Notify>,
    /// The cgroup every claimed flow is attributed to, when the service
    /// attributes one.
    owner_cgroup: Option<PathBuf>,
    /// The frozen cgroups the proxy's subscription is told about.
    frozen: watch::Sender<BTreeSet<PathBuf>>,
    generation: Arc<GenerationFeed>,
    /// Once set, `/flip` paths are denied.
    flipped: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl FakePolicy {
    pub fn start(root: &Path) -> Self {
        Self::start_with_behavior(
            root,
            false,
            Duration::ZERO,
            false,
            GenerationMode::Unsupported,
        )
    }

    /// Start a policy service that answers decision generation
    /// subscriptions as `generation` says.
    pub fn start_with_generation(root: &Path, generation: GenerationMode) -> Self {
        Self::start_with_behavior(root, false, Duration::ZERO, false, generation)
    }

    /// Start a policy service that takes `delay` to answer each flow claim,
    /// so claims for a burst of connections overlap.
    pub fn start_slow_claims(root: &Path, delay: Duration) -> Self {
        Self::start_with_behavior(root, false, delay, false, GenerationMode::Unsupported)
    }

    /// Start a policy service that rejects every flow claim, so the proxy's
    /// connection-level failure path can be observed.
    pub fn start_claim_error(root: &Path) -> Self {
        Self::start_with_behavior(
            root,
            true,
            Duration::ZERO,
            false,
            GenerationMode::Unsupported,
        )
    }

    /// Start a policy service that attributes every flow to one cgroup, which
    /// [`set_owner_frozen`](Self::set_owner_frozen) freezes and thaws.
    pub fn start_with_owner(root: &Path) -> Self {
        Self::start_with_behavior(
            root,
            false,
            Duration::ZERO,
            true,
            GenerationMode::Unsupported,
        )
    }

    fn start_with_behavior(
        root: &Path,
        claim_errors: bool,
        claim_delay: Duration,
        attribute_owner: bool,
        generation_mode: GenerationMode,
    ) -> Self {
        let socket = root.join("policy.sock");
        let listener = UnixListener::bind(&socket).expect("bind fake policy socket");
        let events = Arc::new(Mutex::new(PolicyEvents::default()));
        let task_events = events.clone();
        let cancel_gate = Arc::new(Notify::new());
        let release_gate = Arc::new(Notify::new());
        let task_release_gate = release_gate.clone();
        let refused_connections = Arc::new(AtomicUsize::new(0));
        let task_refused = refused_connections.clone();
        let live_connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let owner_cgroup = attribute_owner.then(|| root.join("owner.scope"));
        let frozen = watch::Sender::new(BTreeSet::new());
        let generation = Arc::new(GenerationFeed {
            value: watch::Sender::new(1),
            available: AtomicBool::new(true),
            cut: watch::Sender::new(0),
            served: AtomicUsize::new(0),
        });
        let flipped = Arc::new(AtomicBool::new(false));

        let behavior = PolicyBehavior {
            claim_errors,
            claim_delay,
            owner_cgroup: owner_cgroup.clone(),
            frozen: frozen.clone(),
            generation_mode,
            generation: generation.clone(),
            flipped: flipped.clone(),
            claims: Arc::new(AtomicUsize::new(0)),
        };

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let events = task_events.clone();
                let cancel_gate = cancel_gate.clone();
                let release_gate = task_release_gate.clone();
                let admitted = live_connections.clone().try_acquire_owned().ok();
                if admitted.is_none() {
                    task_refused.fetch_add(1, Ordering::SeqCst);
                }
                tokio::spawn(serve_policy_connection(
                    stream,
                    events,
                    cancel_gate,
                    release_gate,
                    behavior.clone(),
                    admitted,
                ));
            }
        });

        Self {
            socket,
            events,
            refused_connections,
            release_gate,
            owner_cgroup,
            frozen,
            generation,
            flipped,
            task,
        }
    }

    /// Allow the HTTP check of a `/pending` request that waits for it, as a
    /// user approving a prompt would.
    pub fn approve_pending(&self) {
        self.release_gate.notify_one();
    }

    /// How many decision generation subscriptions the fake has served.
    pub fn generation_subscriptions(&self) -> usize {
        self.generation.served.load(Ordering::SeqCst)
    }

    /// Publish a new decision generation, as policyd does when an answer it
    /// gave could now come out differently.
    pub fn bump_generation(&self) {
        self.generation.value.send_modify(|value| *value += 1);
    }

    /// End every decision generation subscription and refuse new ones until
    /// [`restore_generation_subscriptions`](Self::restore_generation_subscriptions).
    pub fn cut_generation_subscriptions(&self) {
        self.generation.available.store(false, Ordering::SeqCst);
        self.generation.cut.send_modify(|ticks| *ticks += 1);
    }

    /// Serve decision generation subscriptions again.
    pub fn restore_generation_subscriptions(&self) {
        self.generation.available.store(true, Ordering::SeqCst);
    }

    /// From now on `/flip` paths are denied; they were allowed before.
    pub fn deny_flip_paths(&self) {
        self.flipped.store(true, Ordering::SeqCst);
    }

    /// Publish the owner cgroup as frozen or running, as policyd does when
    /// it freezes or thaws a sandbox.
    pub fn set_owner_frozen(&self, frozen: bool) {
        let owner = self
            .owner_cgroup
            .clone()
            .expect("the policy service attributes an owner");

        self.frozen.send_modify(|cgroups| {
            if frozen {
                cgroups.insert(owner);
            } else {
                cgroups.remove(&owner);
            }
        });
    }
}

#[derive(Clone)]
struct PolicyBehavior {
    claim_errors: bool,
    claim_delay: Duration,
    owner_cgroup: Option<PathBuf>,
    frozen: watch::Sender<BTreeSet<PathBuf>>,
    generation_mode: GenerationMode,
    generation: Arc<GenerationFeed>,
    flipped: Arc<AtomicBool>,
    claims: Arc<AtomicUsize>,
}

async fn write_reply(writer: &mut tokio::net::unix::OwnedWriteHalf, reply: &RpcReply) -> bool {
    let encoded = serde_json::to_vec(reply).expect("encode policy reply");

    writer.write_all(&encoded).await.is_ok()
        && writer.write_all(b"\n").await.is_ok()
        && writer.flush().await.is_ok()
}

/// Answer a frozen-cgroups subscription: the set as it is now, then again
/// after every change, until the proxy closes the connection.
async fn publish_frozen_cgroups(
    writer: &mut tokio::net::unix::OwnedWriteHalf,
    mut frozen: watch::Receiver<BTreeSet<PathBuf>>,
) {
    loop {
        let cgroups = frozen.borrow_and_update().clone();

        if !write_reply(writer, &RpcReply::FrozenCgroups { cgroups }).await
            || frozen.changed().await.is_err()
        {
            return;
        }
    }
}

/// Answer a decision generation subscription: the generation as it is now,
/// then again after every change, until the proxy closes the connection or
/// the test cuts the subscription.
async fn publish_generation(writer: &mut tokio::net::unix::OwnedWriteHalf, feed: &GenerationFeed) {
    let mut value = feed.value.subscribe();
    let mut cut = feed.cut.subscribe();
    feed.served.fetch_add(1, Ordering::SeqCst);

    loop {
        let generation = *value.borrow_and_update();

        if !write_reply(writer, &RpcReply::DecisionGeneration { generation }).await {
            return;
        }

        tokio::select! {
            changed = value.changed() => if changed.is_err() { return },
            _ = cut.changed() => return,
        }
    }
}

async fn serve_policy_connection(
    stream: tokio::net::UnixStream,
    events: Arc<Mutex<PolicyEvents>>,
    cancel_gate: Arc<Notify>,
    release_gate: Arc<Notify>,
    behavior: PolicyBehavior,
    slot: Option<tokio::sync::OwnedSemaphorePermit>,
) {
    let (reader, mut writer) = stream.into_split();

    let Some(_slot) = slot else {
        let encoded = serde_json::to_vec(&RpcReply::Error(ErrorReply::new(
            "too many connections for this uid",
        )))
        .expect("encode policy reply");
        let _ = writer.write_all(&encoded).await;
        let _ = writer.write_all(b"\n").await;
        return;
    };

    let mut reader = BufReader::new(reader);
    let mut line = String::new();

    while reader.read_line(&mut line).await.is_ok() && !line.is_empty() {
        let value: serde_json::Value = match serde_json::from_str(line.trim()) {
            Ok(value) => value,
            Err(_) => break,
        };

        let Some(op) = value.get("op").and_then(serde_json::Value::as_str) else {
            break;
        };

        if op == "subscribe_frozen_cgroups" {
            publish_frozen_cgroups(&mut writer, behavior.frozen.subscribe()).await;
            break;
        }

        if op == "subscribe_decision_generation" {
            match behavior.generation_mode {
                GenerationMode::Unsupported => {}
                GenerationMode::Refused => {
                    write_reply(&mut writer, &RpcReply::Error(ErrorReply::new("unknown op"))).await;
                }
                GenerationMode::Published => {
                    if behavior.generation.available.load(Ordering::SeqCst) {
                        publish_generation(&mut writer, &behavior.generation).await;
                    }
                }
            }
            break;
        }

        if op == "claim_network_flow" {
            sleep(behavior.claim_delay).await;
        }

        let Some(reply) =
            handle_policy_operation(op, &value, &events, &cancel_gate, &release_gate, &behavior)
                .await
        else {
            break;
        };

        if !write_reply(&mut writer, &reply).await {
            break;
        }

        line.clear();
    }
}

async fn handle_policy_operation(
    op: &str,
    value: &serde_json::Value,
    events: &Arc<Mutex<PolicyEvents>>,
    cancel_gate: &Notify,
    release_gate: &Notify,
    behavior: &PolicyBehavior,
) -> Option<RpcReply> {
    match op {
        "open_proxy_session" => Some(RpcReply::ProxySession(ProxySessionReply {
            ok: true,
            proxy_session: ProxySessionToken::from_bytes([1; 32]),
        })),

        "claim_network_flow" => Some(handle_claim(value, events, behavior)),
        "claim_network_flow_by_source" => Some(handle_claim_by_source(value, events, behavior)),
        "rebind_network_flow" => Some(handle_rebind(value, events)),
        "check_http" => {
            Some(handle_check(value, events, cancel_gate, release_gate, &behavior.flipped).await)
        }
        "release_network_flow" => Some(handle_release(value, events)),
        "cancel_check" => Some(handle_cancel(value, events, cancel_gate)),
        _ => None,
    }
}

fn parse_policy_field<T: serde::de::DeserializeOwned>(value: &serde_json::Value, name: &str) -> T {
    serde_json::from_value(value.get(name).cloned().expect(name)).expect(name)
}

fn handle_claim(
    value: &serde_json::Value,
    events: &Arc<Mutex<PolicyEvents>>,
    behavior: &PolicyBehavior,
) -> RpcReply {
    let flow = parse_policy_field(value, "flow");
    handle_claim_flow(value, flow, events, behavior)
}

fn handle_claim_by_source(
    value: &serde_json::Value,
    events: &Arc<Mutex<PolicyEvents>>,
    behavior: &PolicyBehavior,
) -> RpcReply {
    let selector: NetworkFlowSelector = parse_policy_field(value, "selector");

    let flow = NetworkFlowKey::new(
        selector.protocol(),
        selector.source_ip(),
        selector.source_port(),
        selector.source_ip(),
        selector.destination_port(),
    );

    handle_claim_flow(value, flow, events, behavior)
}

fn handle_claim_flow(
    value: &serde_json::Value,
    flow: NetworkFlowKey,
    events: &Arc<Mutex<PolicyEvents>>,
    behavior: &PolicyBehavior,
) -> RpcReply {
    let connection_id = parse_policy_field(value, "connection_id");

    events
        .lock()
        .expect("policy events lock")
        .claims
        .push(ClaimEvent {
            flow: flow.clone(),
            connection_id,
        });

    if behavior.claim_errors {
        RpcReply::Error(ErrorReply::new("unknown connection identifier"))
    } else {
        // A policyd that publishes a generation also tells its flows apart.
        let mut token = [2; 32];

        if behavior.generation_mode == GenerationMode::Published {
            let claim = behavior.claims.fetch_add(1, Ordering::SeqCst);
            token[..8].copy_from_slice(&u64::try_from(claim).expect("claim count").to_be_bytes());
        }

        RpcReply::FlowClaim(FlowClaimReply {
            ok: true,
            attribution_token: AttributionToken::from_bytes(token),
            flow,
            policy_host: NormalizedPolicyHost::parse("localhost").expect("valid policy host"),
            owner_cgroup: behavior.owner_cgroup.clone(),
        })
    }
}

fn handle_rebind(value: &serde_json::Value, events: &Arc<Mutex<PolicyEvents>>) -> RpcReply {
    let flow = parse_policy_field(value, "flow");

    events
        .lock()
        .expect("policy events lock")
        .rebinds
        .push(flow);

    RpcReply::Simple(SimpleOkReply::OK)
}

async fn handle_check(
    value: &serde_json::Value,
    events: &Arc<Mutex<PolicyEvents>>,
    cancel_gate: &Notify,
    release_gate: &Notify,
    flipped: &AtomicBool,
) -> RpcReply {
    let request: HttpRequest = parse_policy_field(value, "request");
    let url = request.url.to_string();

    events
        .lock()
        .expect("policy events lock")
        .checks
        .push(request.clone());

    let request_id = || parse_policy_field(value, "request_id");

    if url.contains("/policy-error") {
        RpcReply::Proxy(agent_sandbox_core::ProxyReply::from_reply(
            request_id(),
            RpcReply::Error(ErrorReply::new("socket owner changed")),
        ))
    } else if url.contains("/pending") {
        release_gate.notified().await;

        events
            .lock()
            .expect("policy events lock")
            .decisions
            .push(true);

        RpcReply::Proxy(agent_sandbox_core::ProxyReply::from_reply(
            request_id(),
            RpcReply::HttpCheck(HttpCheckReply::from_verdict(
                request,
                Verdict::allowed(VerdictSource::policy()),
            )),
        ))
    } else if url.contains("/cancel") {
        cancel_gate.notified().await;

        RpcReply::Proxy(agent_sandbox_core::ProxyReply::from_reply(
            request_id(),
            RpcReply::HttpCheck(HttpCheckReply::blocked(
                "agent-sandbox: HTTP check cancelled",
            )),
        ))
    } else {
        let allowed =
            !(url.contains("/deny") || url.contains("/flip") && flipped.load(Ordering::SeqCst));
        let source = if url.contains("/once") {
            VerdictSource::Scope(agent_sandbox_core::ApprovalScope::Once)
        } else if url.contains("/session") {
            VerdictSource::Scope(agent_sandbox_core::ApprovalScope::Session)
        } else {
            VerdictSource::policy()
        };

        events
            .lock()
            .expect("policy events lock")
            .decisions
            .push(allowed);

        RpcReply::Proxy(agent_sandbox_core::ProxyReply::from_reply(
            request_id(),
            RpcReply::HttpCheck(HttpCheckReply::from_verdict(
                request,
                if allowed {
                    Verdict::allowed(source)
                } else {
                    Verdict::denied(source)
                },
            )),
        ))
    }
}

fn handle_release(value: &serde_json::Value, events: &Arc<Mutex<PolicyEvents>>) -> RpcReply {
    let token = parse_policy_field(value, "attribution_token");
    let connection_id = parse_policy_field(value, "connection_id");

    events
        .lock()
        .expect("policy events lock")
        .releases
        .push(FlowRelease {
            token,
            connection_id,
        });

    RpcReply::Simple(SimpleOkReply::OK)
}

fn handle_cancel(
    value: &serde_json::Value,
    events: &Arc<Mutex<PolicyEvents>>,
    cancel_gate: &Notify,
) -> RpcReply {
    let request_id = parse_policy_field(value, "request_id");

    events
        .lock()
        .expect("policy events lock")
        .cancellations
        .push(request_id);

    cancel_gate.notify_waiters();
    RpcReply::Simple(SimpleOkReply::OK)
}

impl Drop for FakePolicy {
    fn drop(&mut self) {
        self.task.abort();
    }
}
