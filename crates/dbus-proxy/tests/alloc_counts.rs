//! Allocation-count integration tests for `agent-sandbox-dbus-proxy` hot paths.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::HashMap,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use agent_sandbox_core::{StackBuf, policy::DbusBus};
use agent_sandbox_dbus_proxy::{target_from_message, wire_target_from_message};
use zbus::{Message, Variant};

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
fn wire_target_from_message_does_not_allocate() {
    let mut sig_buf = StackBuf::<260>::new();

    let start_service = Message::method_call("/org/freedesktop/DBus", "StartServiceByName")
        .destination("org.freedesktop.DBus")
        .interface("org.freedesktop.DBus")
        .build(&("org.example.App", 0_u32))
        .expect("build StartServiceByName message");
    let start_header = start_service.header();
    let start_owned = target_from_message(&start_service, DbusBus::Session);

    let allocs_one = measure_allocs(|| {
        let target = wire_target_from_message(
            &start_service,
            &start_header,
            DbusBus::Session,
            &mut sig_buf,
        );
        assert_eq!(target.signature.as_ref(), start_owned.signature);
        assert_eq!(target.arguments.len(), 1);
        assert_eq!(target.arguments.iter().next(), Some("org.example.App"));
    });
    assert_eq!(
        allocs_one, 0,
        "wire_target_from_message (StartServiceByName) allocated {allocs_one} times"
    );

    let prop_get = Message::method_call("/org/example/Object", "Get")
        .destination("org.example.Service")
        .interface("org.freedesktop.DBus.Properties")
        .build(&("org.example.Interface", "Status"))
        .expect("build Properties.Get message");
    let prop_header = prop_get.header();
    let prop_owned = target_from_message(&prop_get, DbusBus::Session);

    let allocs_two = measure_allocs(|| {
        let target =
            wire_target_from_message(&prop_get, &prop_header, DbusBus::Session, &mut sig_buf);
        assert_eq!(target.signature.as_ref(), prop_owned.signature);
        assert_eq!(target.arguments.len(), 2);
        let mut args = target.arguments.iter();
        assert_eq!(args.next(), Some("org.example.Interface"));
        assert_eq!(args.next(), Some("Status"));
    });
    assert_eq!(
        allocs_two, 0,
        "wire_target_from_message (Properties.Get) allocated {allocs_two} times"
    );

    let open_uri = Message::method_call("/org/freedesktop/portal/desktop", "OpenURI")
        .destination("org.freedesktop.portal.Desktop")
        .interface("org.freedesktop.portal.OpenURI")
        .build(&("", "https://auth.test", HashMap::<&str, Variant<'_>>::new()))
        .expect("build OpenURI message");
    let open_uri_header = open_uri.header();
    let open_uri_owned = target_from_message(&open_uri, DbusBus::Session);
    assert_eq!(open_uri_owned.signature, "(ssa{sv})");

    let allocs_open_uri = measure_allocs(|| {
        let target =
            wire_target_from_message(&open_uri, &open_uri_header, DbusBus::Session, &mut sig_buf);
        assert_eq!(target.signature.as_ref(), open_uri_owned.signature);
        assert_eq!(target.signature.as_ref(), "(ssa{sv})");
    });
    assert_eq!(
        allocs_open_uri, 0,
        "wire_target_from_message (OpenURI) allocated {allocs_open_uri} times"
    );
}
