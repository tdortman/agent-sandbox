//! Allocation-count integration tests for `agent-sandbox-core` hot paths.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    io,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use agent_sandbox_core::{
    DbusMessageKind, DbusRule, DbusTarget, HttpMethod, HttpRequest, HttpRule, HttpRuleTarget,
    HttpUrl, RpcReply, RpcRequest, SecretAccess, SecretOperation, SecretPartition, SecretRule,
    SecretTarget, StackBuf, Verdict, VerdictSource, WireHttpRequest, WireSecretRequest,
    decode_rpc_message, parse_rpc_envelope,
    rpc::{
        CheckReply, DbusCheckReply, ErrorReply, FilesystemCheckReply, HttpCheckReply,
        ResourceCheckReply, SecretCheckReply,
    },
};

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
    // Warm up caches and lazy buffers before counting.
    f();
    ALLOCS.store(0, Ordering::SeqCst);
    COUNTING.store(true, Ordering::SeqCst);
    f();
    COUNTING.store(false, Ordering::SeqCst);
    ALLOCS.load(Ordering::SeqCst)
}

#[test]
fn hot_wire_and_matcher_paths_do_not_allocate() {
    let url = HttpUrl::parse("https://api.example.com/v1/items").expect("valid URL");
    let http_req = HttpRequest {
        method: HttpMethod::parse("GET").expect("valid method"),
        url,
        session: None,
    };
    let mut url_buf = StackBuf::<512>::new();
    let mut json_buf = Vec::with_capacity(1024);

    let wire_http_allocs = measure_allocs(|| {
        url_buf.clear();
        let wire = WireHttpRequest::from_request_into(&http_req, &mut url_buf);
        json_buf.clear();
        serde_json::to_writer(&mut json_buf, &wire).expect("serialize WireHttpRequest");
        std::hint::black_box(json_buf.len());
    });
    assert_eq!(
        wire_http_allocs, 0,
        "WireHttpRequest::from_request_into + to_writer allocated {wire_http_allocs} times"
    );

    let req_lines = [
        r#"{"op":"check","host":"api.example.com","connect_host":"93.184.216.34","port":443,"scheme":"https","url":"https://api.example.com:443","aliases":["api.example.com"],"ctx":{"cwd":"/work","pid":4242,"sandbox_session_id":"s1"}}"#,
        r#"{"op":"check_http","proxy_session":"0101010101010101010101010101010101010101010101010101010101010101","request_id":"01890a5d-ac96-774b-bcce-b302099a8058","attribution_token":"0202020202020202020202020202020202020202020202020202020202020202","request":{"method":"GET","url":"https://api.example.com/v1/items"}}"#,
        r#"{"op":"check_filesystem","path":"/work/a","access":"read_write","ctx":{"cwd":"/work","pid":4242,"sandbox_session_id":"s1"}}"#,
        r#"{"op":"check_resource","kind":"device","path":"/dev/nvidia0","access":"open_read_write","ctx":{"cwd":"/work","pid":4242,"sandbox_session_id":"s1"}}"#,
        r#"{"op":"check_dbus","target":{"bus":"session","destination":"org.freedesktop.DBus","object_path":"/org/freedesktop/DBus","interface":"org.freedesktop.DBus","member":"RequestName","message_kind":"method_call","signature":"su","arguments":["org.example.App"],"fd_metadata":[]},"ctx":{"cwd":"/work","pid":4242,"sandbox_session_id":"s1"}}"#,
        r#"{"op":"check_secret","request":{"partition":"own_package","collection":"kdewallet","is_default_collection":true,"attributes":{"service":"gh"},"label":"GitHub token","access":"read","operation":"get_secret"},"ctx":{"pid":4242,"uid":1000,"sandbox_session_id":"s1"}}"#,
    ];
    for line in req_lines {
        let allocs = measure_allocs(|| {
            let env = parse_rpc_envelope(line).expect("parse_rpc_envelope");
            std::hint::black_box(&env.request);
        });
        assert_eq!(
            allocs, 0,
            "parse_rpc_envelope allocated {allocs} times for {line}"
        );
    }

    let replies = [
        RpcReply::Check(CheckReply::from_verdict(Verdict::allowed(
            VerdictSource::Static,
        ))),
        RpcReply::HttpCheck(HttpCheckReply::from_verdict(Verdict::allowed(
            VerdictSource::Static,
        ))),
        RpcReply::FilesystemCheck(FilesystemCheckReply::from_verdict(Verdict::allowed(
            VerdictSource::Static,
        ))),
        RpcReply::ResourceCheck(ResourceCheckReply::from_verdict(Verdict::allowed(
            VerdictSource::Static,
        ))),
        RpcReply::DbusCheck(DbusCheckReply::from_verdict(Verdict::allowed(
            VerdictSource::Static,
        ))),
        RpcReply::SecretCheck(SecretCheckReply::from_verdict(Verdict::allowed(
            VerdictSource::Static,
        ))),
        RpcReply::Error(ErrorReply::new("invalid request")),
    ];
    for reply in &replies {
        let allocs = measure_allocs(|| {
            json_buf.clear();
            serde_json::to_writer(&mut json_buf, reply).expect("serialize RpcReply");
            std::hint::black_box(json_buf.len());
        });
        assert_eq!(
            allocs, 0,
            "RpcReply serialize allocated {allocs} times for {reply:?}"
        );
        let decode_allocs = measure_allocs(|| {
            let msg = decode_rpc_message(&json_buf).expect("decode_rpc_message");
            std::hint::black_box(&msg);
        });
        let expected_decode = usize::from(matches!(reply, RpcReply::Error(_)));
        assert_eq!(
            decode_allocs, expected_decode,
            "decode_rpc_message allocated {decode_allocs} times for {reply:?}"
        );
    }

    let http_rule_json = r#"{"methods":["GET"],"url":"https://api.example.com/v1/*","port":443}"#;
    let http_rule: HttpRule = serde_json::from_str(http_rule_json).expect("parse HttpRule");
    let http_target: std::sync::Arc<HttpRuleTarget> = http_rule.target().expect("compile HttpRule");
    let mut match_url_buf = StackBuf::<512>::new();
    let wire_http = WireHttpRequest::from_request_into(&http_req, &mut match_url_buf);
    let http_match_allocs = measure_allocs(|| {
        let parsed = wire_http.parse_ref().expect("parse_ref");
        assert!(http_target.matches_ref(&parsed));
    });
    assert_eq!(
        http_match_allocs, 0,
        "HttpRuleTarget::matches_ref allocated {http_match_allocs} times"
    );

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
    let dbus_rule = DbusRule::new(dbus_target, "allow");
    let dbus_line = r#"{"op":"check_dbus","target":{"bus":"session","destination":"org.freedesktop.DBus","object_path":"/org/freedesktop/DBus","interface":"org.freedesktop.DBus","member":"RequestName","message_kind":"method_call","signature":"su","arguments":["org.example.App"],"fd_metadata":[]},"ctx":{"pid":4242}}"#;
    let RpcRequest::CheckDbus {
        target: dbus_wire, ..
    } = serde_json::from_str(dbus_line).expect("decode check_dbus")
    else {
        panic!("expected CheckDbus");
    };
    let dbus_match_allocs = measure_allocs(|| {
        assert!(dbus_rule.matches_wire(&dbus_wire));
    });
    assert_eq!(
        dbus_match_allocs, 0,
        "DbusRule::matches_wire allocated {dbus_match_allocs} times"
    );

    let secret_rule = SecretRule::new(
        SecretTarget {
            partition: SecretPartition::OwnPackage,
            collection: "kdewallet".to_owned(),
            attributes: std::iter::once(("service".to_owned(), "gh".to_owned())).collect(),
            label: Some("GitHub token".to_owned()),
            access: SecretAccess::Read,
        },
        "allow",
    );
    let secret_json = r#"{"partition":"own_package","collection":"kdewallet","is_default_collection":true,"attributes":{"service":"gh"},"label":"GitHub token","access":"read","operation":"get_secret"}"#;
    let secret_wire: WireSecretRequest<'_> =
        serde_json::from_str(secret_json).expect("decode WireSecretRequest");
    let _ = io::sink();
    let _ = SecretOperation::GetSecret;
    let secret_match_allocs = measure_allocs(|| {
        assert!(secret_rule.matches_wire(&secret_wire, true));
    });
    assert_eq!(
        secret_match_allocs, 0,
        "SecretRule::matches_wire allocated {secret_match_allocs} times"
    );
}
