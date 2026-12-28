//! Allocation-count integration tests for `agent-sandbox-policyd` hot paths.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    borrow::Cow,
    fs,
    net::TcpListener,
    num::NonZeroU16,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use agent_sandbox_core::{
    DbusMessageKind, DbusRule, DbusTarget, DeviceAccess, FileAccess, FilesystemRule,
    FlowRegistration, HttpRule, NetworkRule, Policy, ProcessIds, ProxyConnectionId, ProxyRequestId,
    ResolvedRequestContext, ResourceAccess, ResourceKind, ResourceRule, SandboxPaths, SecretAccess,
    SecretPartition, SecretRule, SecretTarget, WireDbusTarget, WireHttpRequest, WireSecretRequest,
    WireStringList, merge_policy::policy_json, socket_owner::process_start_time_ticks,
};
use agent_sandbox_policyd::{PolicyStore, PolicydArgs};

struct CountingAllocator;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static TEST_LOCK: Mutex<()> = Mutex::new(());

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

// SAFETY: delegates every allocation and deallocation directly to `System`.
#[allow(unsafe_code, reason = "counting test allocator wraps System")]
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System::alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: delegates directly to `System::dealloc`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: delegates directly to `System::realloc`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn measure_allocs(mut f: impl FnMut()) -> usize {
    let _guard = TEST_LOCK.lock().expect("alloc test mutex");
    f();
    ALLOCS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    f();
    COUNTING.store(false, Ordering::SeqCst);
    ALLOCS.load(Ordering::SeqCst)
}

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "agent-sandbox-policyd-alloc-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn test_store(dir: &Path) -> PolicyStore {
    let declarative = dir.join("policy.json");
    let mut policy = Policy::default();
    policy.network.direct.allow = vec![NetworkRule::new("api.example.com", 443, "allow api")];
    policy.network.http.allow = vec![HttpRule {
        url: "https://api.example.com/v1/*".into(),
        methods: vec!["GET".into()],
        port: NonZeroU16::new(443).expect("443 is nonzero"),
        comment: Some("allow http".into()),
    }];
    policy.filesystem.allow = vec![FilesystemRule::new(
        "/tmp/alloc-allowed",
        FileAccess::ReadWrite,
        "allow fs",
    )];
    policy.resources.allow = vec![ResourceRule::new(
        ResourceKind::Device,
        "/dev/null",
        ResourceAccess::Device(DeviceAccess::ReadWrite),
        "allow dev",
    )];
    let mut dbus_target = DbusTarget::session(
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "RequestName",
        DbusMessageKind::MethodCall,
        "su",
        Vec::new(),
    );
    dbus_target.arguments = vec!["org.example.App".to_owned()];
    policy.dbus.allow = vec![DbusRule::new(dbus_target, "allow dbus")];
    policy.secrets.allow = vec![SecretRule::new(
        SecretTarget {
            partition: SecretPartition::Host,
            collection: "kdewallet".into(),
            attributes: std::iter::once(("service".into(), "gh".into())).collect(),
            label: Some("GitHub token".into()),
            access: SecretAccess::Read,
        },
        "allow secret",
    )];
    let encoded = policy_json(&policy).expect("serialize test policy");
    fs::write(&declarative, encoded).expect("write declarative policy");
    PolicyStore::new(PolicydArgs {
        host_socket: dir.join("host.sock"),
        sandbox_socket: dir.join("sandbox.sock"),
        proxy_socket: None,
        proxy_gid: None,
        declarative,
        export_json: dir.join("export.json"),
        approval_timeout: Duration::from_secs(5),
        interactive_approval: false,
        ui_spawn_cmd: None,
        package_declarative: Vec::new(),
        fs_monitor_cmd: None,
        fs_ignore_static_allows: false,
        syscall_broker_cmd: None,
        fuse_mount_cmd: None,
    })
}

struct ListenerIdentity {
    fd_hint: u32,
    inode: u64,
}

fn find_listener_fd_and_inode(listener: &TcpListener) -> ListenerIdentity {
    use std::os::fd::AsRawFd as _;
    let fd = listener.as_raw_fd();
    let link = format!("/proc/self/fd/{fd}");
    let meta = fs::metadata(&link).expect("stat listener fd");
    ListenerIdentity {
        fd_hint: u32::try_from(fd).expect("fd fits u32"),
        inode: meta.ino(),
    }
}

#[test]
fn rule_decided_policy_checks_stay_within_budget() {
    let dir = temp_dir();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("current_thread runtime");
    let store = test_store(&dir);
    let pid = std::process::id();
    let start_ticks = process_start_time_ticks(pid).expect("process start time ticks");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let local_port = listener.local_addr().expect("listener addr").port();
    let listener_id = find_listener_fd_and_inode(&listener);
    let fd_hint = listener_id.fd_hint;
    let socket_inode = listener_id.inode;

    let session_reply = rt
        .block_on(store.open_proxy_session(1))
        .expect("open proxy session");
    let proxy_session = session_reply.proxy_session;

    let reg_json = format!(
        r#"{{"flow":{{"protocol":"tcp","source_ip":"127.0.0.1","source_port":{local_port},"destination_ip":"93.184.216.34","destination_port":443}},"owner":{{"pid":{pid},"uid":{uid},"process_start_time_ticks":{start_ticks},"socket_inode":{socket_inode}}},"policy_host":"api.example.com","ctx":{{}}}}"#,
        uid = nix::unistd::getuid().as_raw(),
    );
    let registration: FlowRegistration =
        serde_json::from_str(&reg_json).expect("decode FlowRegistration");
    let flow = *registration.flow();
    rt.block_on(store.register_network_flow(registration, Some(fd_hint)))
        .expect("register network flow");
    let claim = rt
        .block_on(store.claim_network_flow(proxy_session, flow, ProxyConnectionId::new()))
        .expect("claim network flow");
    let token = claim.attribution_token;

    let http_json = r#"{"method":"GET","url":"https://api.example.com/v1/items"}"#;
    let wire_http: WireHttpRequest<'_> =
        serde_json::from_str(http_json).expect("decode WireHttpRequest");
    let http_allocs = measure_allocs(|| {
        let req_id = ProxyRequestId::new();
        let reply = rt
            .block_on(store.check_http(proxy_session, req_id, token, &wire_http))
            .expect("check_http");
        assert!(reply.verdict.allowed, "check_http denied: {reply:?}");
    });
    eprintln!("policyd check_http (rule allow) allocs = {http_allocs}");

    let net_allocs = measure_allocs(|| {
        let req_id = ProxyRequestId::new();
        let reply = rt
            .block_on(store.check_network_flow(
                proxy_session,
                req_id,
                token,
                WireStringList::empty(),
            ))
            .expect("check_network_flow");
        assert!(
            reply.verdict.allowed,
            "check_network_flow denied: {reply:?}"
        );
    });
    eprintln!("policyd check_network_flow (rule allow) allocs = {net_allocs}");

    let ctx = ResolvedRequestContext::new(
        SandboxPaths::default(),
        ProcessIds::from_options(Some(pid), None),
        None,
    );
    let fs_path = Path::new("/tmp/alloc-allowed");
    let fs_allocs = measure_allocs(|| {
        let reply = rt.block_on(store.check_filesystem(
            Cow::Borrowed(fs_path),
            FileAccess::ReadWrite,
            ctx.clone(),
        ));
        assert!(reply.verdict.allowed, "check_filesystem denied: {reply:?}");
    });
    eprintln!("policyd check_filesystem (rule allow) allocs = {fs_allocs}");

    let dev_path = Path::new("/dev/null");
    let res_allocs = measure_allocs(|| {
        let reply = rt.block_on(store.check_resource(
            ResourceKind::Device,
            Cow::Borrowed(dev_path),
            ResourceAccess::Device(DeviceAccess::ReadWrite),
            ctx.clone(),
        ));
        assert!(reply.verdict.allowed, "check_resource denied: {reply:?}");
    });
    eprintln!("policyd check_resource (rule allow) allocs = {res_allocs}");

    let dbus_json = r#"{"bus":"session","destination":"org.freedesktop.DBus","object_path":"/org/freedesktop/DBus","interface":"org.freedesktop.DBus","member":"RequestName","message_kind":"method_call","signature":"su","arguments":["org.example.App"],"fd_metadata":[]}"#;
    let dbus_target: WireDbusTarget<'_> =
        serde_json::from_str(dbus_json).expect("decode WireDbusTarget");
    let dbus_allocs = measure_allocs(|| {
        let reply = rt.block_on(store.check_dbus(dbus_target.clone(), ctx.clone()));
        assert!(reply.verdict.allowed, "check_dbus denied: {reply:?}");
    });
    eprintln!("policyd check_dbus (rule allow) allocs = {dbus_allocs}");

    let secret_json = r#"{"partition":"host","collection":"kdewallet","is_default_collection":true,"attributes":{"service":"gh"},"label":"GitHub token","access":"read","operation":"get_secret"}"#;
    let secret_req: WireSecretRequest<'_> =
        serde_json::from_str(secret_json).expect("decode WireSecretRequest");
    let secret_allocs = measure_allocs(|| {
        let reply = rt.block_on(store.check_secret(secret_req.clone(), ctx.clone()));
        assert!(reply.verdict.allowed, "check_secret denied: {reply:?}");
    });
    eprintln!("policyd check_secret (rule allow) allocs = {secret_allocs}");

    let _ = fs::remove_dir_all(&dir);
    let max_runtime_alloc = usize::from(cfg!(debug_assertions));
    assert!(
        http_allocs <= max_runtime_alloc,
        "expected <= {max_runtime_alloc} allocs for check_http, got {http_allocs}"
    );
    assert!(
        net_allocs <= max_runtime_alloc,
        "expected <= {max_runtime_alloc} allocs for check_network_flow, got {net_allocs}"
    );
    assert!(
        res_allocs <= max_runtime_alloc,
        "expected <= {max_runtime_alloc} allocs for check_resource, got {res_allocs}"
    );
    assert!(
        dbus_allocs <= max_runtime_alloc,
        "expected <= {max_runtime_alloc} allocs for check_dbus, got {dbus_allocs}"
    );
    assert!(
        secret_allocs <= max_runtime_alloc,
        "expected <= {max_runtime_alloc} allocs for check_secret, got {secret_allocs}"
    );
    assert!(
        fs_allocs <= 32,
        "expected check_filesystem allocs <= 32 (memoized canonicalize + git root discovery), got \
         {fs_allocs}"
    );
}
