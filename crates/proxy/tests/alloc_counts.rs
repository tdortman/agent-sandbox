//! Allocation-count integration tests for `agent-sandbox-proxy` hot paths.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use agent_sandbox_core::{
    AttributionToken, HttpAuthority, HttpMethod, HttpRequest, HttpScheme, HttpUrl, StackBuf,
    VerdictSource, WireHttpRequest,
};
use agent_sandbox_proxy::{semantic::SemanticRequest, verdict_cache::VerdictCache};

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

#[test]
fn proxy_cache_wire_and_authority_paths_do_not_allocate() {
    let cache = VerdictCache::default();
    cache.publish(1);
    let before = cache.known();
    let token: AttributionToken = serde_json::from_str(
        r#""0202020202020202020202020202020202020202020202020202020202020202""#,
    )
    .expect("decode AttributionToken");
    let request = Arc::new(HttpRequest {
        method: HttpMethod::parse("GET").expect("valid method"),
        url: HttpUrl::parse("https://api.example.com/v1/items").expect("valid URL"),
        session: None,
    });
    cache.store(token, Arc::clone(&request), &VerdictSource::Static, before);

    let lookup_allocs = measure_allocs(|| {
        let hit = cache.lookup(&token, &request).expect("cache hit");
        assert!(Arc::ptr_eq(&hit, &request));
    });
    assert_eq!(
        lookup_allocs, 0,
        "VerdictCache::lookup hit allocated {lookup_allocs} times"
    );

    let mut url_buf = StackBuf::<512>::new();
    let mut json_buf = Vec::with_capacity(512);
    let wire_allocs = measure_allocs(|| {
        url_buf.clear();
        let wire = WireHttpRequest::from_request_into(&request, &mut url_buf);
        json_buf.clear();
        serde_json::to_writer(&mut json_buf, &wire).expect("serialize WireHttpRequest");
        std::hint::black_box(json_buf.len());
    });
    assert_eq!(
        wire_allocs, 0,
        "WireHttpRequest::from_request_into + to_writer allocated {wire_allocs} times"
    );

    let authority =
        HttpAuthority::parse(HttpScheme::Https, "api.example.com:443").expect("valid authority");
    let semantic =
        SemanticRequest::from_typed("GET", HttpScheme::Https, authority, "/v1/items", None, None)
            .expect("valid SemanticRequest");
    let mut auth_buf = StackBuf::<260>::new();
    let auth_allocs = measure_allocs(|| {
        auth_buf.clear();
        let formatted = semantic.write_canonical_authority(&mut auth_buf);
        assert_eq!(formatted, "api.example.com");
    });
    assert_eq!(
        auth_allocs, 0,
        "write_canonical_authority allocated {auth_allocs} times"
    );
}
