//! HTTP/3 scenarios: QUIC policy flow, WebTransport, CONNECT-UDP,
//! streaming, migration, and upstream ECH discovery.

use std::{collections::BTreeSet, future::Future, sync::atomic::Ordering, time::Duration};

use bytes::Buf;
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

use crate::{
    support::{Http3Client, IpVersion, SessionRebind, TransparentHarness, loopback},
    transparent_common::{assert_release_matches_claim, wait_for_release},
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_udp_origin_covers_ipv6_datagrams() {
    let harness = TransparentHarness::start(loopback(IpVersion::V6), 0).await;

    let client = UdpSocket::bind((loopback(IpVersion::V6), 0))
        .await
        .expect("bind UDP client");

    client
        .send_to(b"datagram", harness.udp_origin.address)
        .await
        .expect("send UDP datagram");

    let mut response = [0; 64];

    let size = timeout(Duration::from_secs(2), client.recv(&mut response))
        .await
        .expect("UDP origin response timeout")
        .expect("receive UDP datagram");

    assert_eq!(&response[..size], b"datagram");
    assert_eq!(harness.udp_origin.attempts.load(Ordering::SeqCst), 1);

    assert_eq!(
        harness.udp_origin.received.lock().expect("UDP origin lock")[0],
        b"datagram"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harness_h3_client_reaches_standalone_origin() {
    let root = tempfile::tempdir().expect("temporary directory");
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate CA");
    let ca_cert = root.path().join("ca.pem");
    let ca_key = root.path().join("ca-key.pem");
    std::fs::write(&ca_cert, ca.cert.pem()).expect("write CA certificate");
    std::fs::write(&ca_key, ca.signing_key.serialize_pem()).expect("write CA key");

    let origin = crate::support::Http3Origin::start(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        &ca_cert,
        &ca_key,
        root.path(),
        None,
    )
    .await;

    let client = crate::support::Http3Client::new(&ca_cert);

    let response = client
        .request(origin.address, "localhost", "/allow")
        .await
        .expect("standalone origin request");

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    assert_eq!(origin.attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_upstream_pool_reaches_standalone_origin() {
    let root = tempfile::tempdir().expect("temporary directory");
    let ca = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("generate CA");
    let ca_cert = root.path().join("ca.pem");
    let ca_key = root.path().join("ca-key.pem");
    std::fs::write(&ca_cert, ca.cert.pem()).expect("write CA certificate");
    std::fs::write(&ca_key, ca.signing_key.serialize_pem()).expect("write CA key");

    let origin = crate::support::Http3Origin::start(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        0,
        &ca_cert,
        &ca_key,
        root.path(),
        None,
    )
    .await;

    let pool = std::sync::Arc::new(
        agent_sandbox_proxy::http3::upstream::UpstreamPool::new(
            &ca_cert,
            None,
            Duration::from_secs(2),
            std::sync::Arc::default(),
        )
        .expect("upstream pool"),
    );

    let authority = format!("localhost:{}", origin.address.port());

    let connection = pool
        .connect(
            "https",
            &authority,
            Some(&agent_sandbox_core::AttributionToken::from_bytes([0; 32])),
        )
        .await
        .expect("upstream connect");

    let request = http::Request::builder()
        .method("GET")
        .uri(format!("https://{authority}/allow"))
        .body(())
        .expect("upstream request");

    let mut stream = connection
        .send_request(request)
        .await
        .expect("send upstream request");

    let response = stream.recv_response().await.expect("upstream response");
    assert_eq!(response.status().as_u16(), 200);
    let mut body = Vec::new();

    while let Some(mut chunk) = stream.recv_data().await.expect("upstream body") {
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }

    assert_eq!(body, b"origin-response\n");
    assert_eq!(origin.attempts(), 1);
}

async fn wait_for_h3_condition(mut condition: impl FnMut() -> bool, timeout_seconds: u64) {
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_seconds);

    while std::time::Instant::now() < deadline {
        if condition() {
            return;
        }

        sleep(Duration::from_millis(50)).await;
    }

    panic!("HTTP/3 harness condition was not met in time");
}

/// Unwrap an HTTP/3 probe result, dumping the proxy and origin logs on failure.
async fn expect_http3<T>(
    harness: &TransparentHarness,
    request: impl Future<Output = Result<T, String>>,
) -> T {
    request.await.unwrap_or_else(|error| {
        panic!(
            "{error}\nproxy log:\n{}\norigin log:\n{}",
            std::fs::read_to_string(&harness.proxy_log).unwrap_or_default(),
            std::fs::read_to_string(harness.h3_origin().log_path()).unwrap_or_default()
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_allow_records_policy_and_upstream() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let response = expect_http3(&harness, harness.http3_request("/allow?raw=query")).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.claims.len(), 1);

    assert_eq!(
        events.claims[0].flow.protocol(),
        agent_sandbox_core::FlowProtocol::Udp
    );

    assert_eq!(events.claims[0].flow.source_ip(), loopback(IpVersion::V4));

    assert_eq!(
        events.claims[0].flow.destination_ip(),
        harness.h3_origin().address.ip()
    );

    assert_eq!(
        events.claims[0].flow.destination_port().get(),
        harness.h3_origin().address.port()
    );

    assert_eq!(events.checks.len(), 1);

    assert_eq!(
        events.checks[0].url.to_string(),
        format!(
            "https://localhost:{}/allow",
            harness.h3_origin().address.port()
        )
    );

    assert!(!events.checks[0].url.to_string().contains("raw=query"));
    assert_release_matches_claim(&events);
    drop(events);
    assert_eq!(harness.h3_origin().attempts(), 1);
    assert_eq!(harness.h3_origin().request_heads()[0], "GET /allow");
}

/// The proxy must decrypt a downstream ECH offer using its own key material
/// (the same configuration the sandbox DNS rewrite distributes), so the
/// HTTP/3 policy section sees the inner server name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_ech_offer_is_decrypted() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let response = expect_http3(&harness, harness.http3_ech_request("/allow")).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.claims.len(), 1);
    assert_eq!(events.checks.len(), 1);

    // The policy URL carries the inner (real) server name, proving the
    // encrypted ClientHelloInner was decrypted before routing.
    assert_eq!(
        events.checks[0].url.to_string(),
        format!(
            "https://localhost:{}/allow",
            harness.h3_origin().address.port()
        )
    );

    assert_release_matches_claim(&events);
    drop(events);
    assert_eq!(harness.h3_origin().attempts(), 1);
    assert_eq!(harness.h3_origin().request_heads()[0], "GET /allow");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_disables_0rtt() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::with_early_data(&harness.ca_file());

    let response = client
        .request(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("initial HTTP/3 request");

    assert_eq!(response.body().await, b"origin-response\n");

    let zero_rtt = client
        .zero_rtt_is_accepted(harness.proxy_address, "localhost")
        .await
        .expect("0-RTT probe");

    assert!(
        zero_rtt.is_none(),
        "proxy must not issue a 0-RTT-capable session ticket"
    );

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_forwards_informational_responses() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let answered = client
        .request_with_informational(harness.proxy_address, "localhost", "/informational")
        .await
        .unwrap_or_else(|error| panic!("HTTP/3 informational request failed: {error}"));
    let informational = answered.informational;
    let response = answered.response;

    assert_eq!(informational.len(), 1);

    assert_eq!(
        informational[0]
            .headers()
            .get("link")
            .and_then(|value| value.to_str().ok()),
        Some("</style.css>; rel=preload")
    );

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_rejects_excessive_informational_responses() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let result = client
        .request_with_informational(
            harness.proxy_address,
            "localhost",
            "/informational-overflow",
        )
        .await;

    assert!(result.is_err());
    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_gates_request_body_on_continue() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let response = client
        .request_with_expect(harness.proxy_address, "localhost", "/expect")
        .await
        .unwrap_or_else(|error| panic!("HTTP/3 Expect request failed: {error}"));

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"request-body-ok\n");
    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_forwards_request_trailers() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let response = client
        .request_with_trailers(harness.proxy_address, "localhost", "/request-trailers")
        .await
        .unwrap_or_else(|error| panic!("HTTP/3 request trailers failed: {error}"));

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"request-body-ok\n");
    wait_for_release(&harness).await;
}

/// RFC 9114 section 4.1: an origin may answer and stop reading the request.
/// The client's later request body hits the stopped upstream stream, and the
/// complete response must still reach the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_origin_stops_reading_request_after_responding() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let body = timeout(
        Duration::from_secs(20),
        client.request_origin_stops_reading(
            harness.proxy_address,
            "localhost",
            "/stop-reading",
            Duration::from_millis(500),
            &harness.h3_stream_gate(),
        ),
    )
    .await
    .expect("request timeout")
    .unwrap_or_else(|error| {
        panic!(
            "HTTP/3 response was discarded: {error}\nproxy log:\n{}",
            std::fs::read_to_string(&harness.proxy_log).unwrap_or_default()
        )
    });

    assert_eq!(body, b"response-head;response-tail");
    wait_for_release(&harness).await;
}

/// QUIC associations past the cap are refused, and a freed slot admits the
/// next one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_refuses_associations_beyond_the_cap() {
    let harness =
        TransparentHarness::start_http3_with_connection_cap(loopback(IpVersion::V4), 1).await;
    let client = Http3Client::new(&harness.ca_file());

    let first = client
        .request(harness.proxy_address, "localhost", "/allowed")
        .await
        .unwrap_or_else(|error| panic!("first association failed: {error}"));
    assert_eq!(first.status(), 200);

    let second = timeout(
        Duration::from_secs(10),
        client.request(harness.proxy_address, "localhost", "/allowed"),
    )
    .await
    .expect("a refused association fails promptly");
    assert!(second.is_err(), "the second association is over the cap");

    drop(first);
    let mut served = false;
    for _ in 0..100 {
        if let Ok(Ok(response)) = timeout(
            Duration::from_secs(5),
            client.request(harness.proxy_address, "localhost", "/allowed"),
        )
        .await
        {
            served = response.status() == 200;
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(served, "a freed slot admits a new association");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_forwards_response_trailers() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    let response = harness
        .http3_request("/trailers")
        .await
        .expect("HTTP/3 request");

    assert_eq!(response.status(), 200);
    let received = response.body_with_trailers().await;
    assert_eq!(received.body, b"origin-response\n");

    assert_eq!(
        received
            .trailers
            .get("x-origin-trailer")
            .and_then(|value| value.to_str().ok()),
        Some("present")
    );

    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_retries_approved_session_without_rechecking_policy() {
    let harness =
        TransparentHarness::start_http3_reconnecting_sessions(loopback(IpVersion::V4)).await;

    let client = Http3Client::new(&harness.ca_file());

    let body = expect_http3(
        &harness,
        client.websocket_probe(harness.proxy_address, "localhost", "/allow"),
    )
    .await;

    assert_eq!(body, b"websocket-response\n");
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 2);
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.checks.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_reports_upstream_session_refusal() {
    let harness = TransparentHarness::start_http3_refusing_sessions(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    client
        .websocket_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect_err("upstream session refusal must fail the session");

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_webtransport_child_reaches_upstream() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let body = client
        .webtransport_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("WebTransport child stream");

    assert_eq!(body, b"webtransport-response\n");
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
    assert_eq!(harness.h3_origin().request_heads()[0], "CONNECT /allow");
}

/// The WebTransport association applies a client's move while the session
/// carries no streams or datagrams: the move alone has to wake it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_idle_webtransport_migration_rebinds_policy_flow() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::with_local_ip(&harness.ca_file(), loopback(IpVersion::V4));
    let events = harness.policy_events();
    let rebound = || {
        !events
            .lock()
            .expect("policy events lock")
            .rebinds
            .is_empty()
    };

    let body = Box::pin(expect_http3(
        &harness,
        client.webtransport_probe_after_rebind(
            harness.proxy_address,
            "localhost",
            "/allow",
            SessionRebind {
                local_ip: loopback(IpVersion::V4),
                settled: &rebound,
            },
        ),
    ))
    .await;

    assert_eq!(body, b"webtransport-response\n");
    wait_for_release(&harness).await;
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.rebinds.len(), 1);
    assert_eq!(events.rebinds[0].source_ip(), loopback(IpVersion::V4));

    assert_eq!(
        events.rebinds[0].destination_port().get(),
        harness.h3_origin().address.port()
    );
}

/// A client that runs but never sends its SETTINGS loses its extended
/// CONNECT once the proxy's SETTINGS budget is spent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_running_owner_without_settings_is_refused() {
    let harness = TransparentHarness::start_http3_with_owner(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let mut stall = client
        .connect_before_settings(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("extended CONNECT before SETTINGS");

    timeout(Duration::from_secs(10), stall.status())
        .await
        .expect("the proxy gives up on the SETTINGS")
        .expect_err("an extended CONNECT without SETTINGS must not be answered");

    assert_eq!(harness.h3_origin().attempts(), 0);
}

/// A client frozen before it sent its SETTINGS keeps its whole SETTINGS
/// budget: the request outlives the budget while policyd reports the owner
/// frozen and is served once the thawed client sends them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_frozen_owner_sends_its_settings_after_the_thaw() {
    let harness = TransparentHarness::start_http3_with_owner(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());
    harness.policy.set_owner_frozen(true);

    let mut stall = client
        .connect_before_settings(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("extended CONNECT before SETTINGS");

    // Twice the two seconds a running client gets.
    assert!(
        timeout(Duration::from_secs(4), stall.status())
            .await
            .is_err(),
        "the request must keep waiting while its owner is frozen\nproxy log:\n{}",
        std::fs::read_to_string(&harness.proxy_log).unwrap_or_default()
    );

    harness.policy.set_owner_frozen(false);
    stall
        .send_settings()
        .await
        .expect("SETTINGS after the thaw");

    let status = expect_http3(&harness, async {
        timeout(Duration::from_secs(5), stall.status())
            .await
            .map_err(|_| "no response after the SETTINGS arrived".to_owned())?
    })
    .await;

    assert_eq!(status, 200);
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_retries_webtransport_session_without_rechecking_policy() {
    let harness =
        TransparentHarness::start_http3_reconnecting_sessions(loopback(IpVersion::V4)).await;

    let client = Http3Client::new(&harness.ca_file());

    let body = client
        .webtransport_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("WebTransport session retry");

    assert_eq!(body, b"webtransport-response\n");
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 2);
    let events = harness.policy_events();
    assert_eq!(events.lock().expect("policy events lock").checks.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_rejects_unapproved_webtransport_session() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    client
        .webtransport_invalid_session_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect_err("unapproved WebTransport session must reset");

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_missing_datagram_setting_fails_closed() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let result = client
        .webtransport_probe_without_datagram(harness.proxy_address, "localhost", "/allow")
        .await;

    assert!(result.is_err());
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_upstream_missing_session_settings_fails_closed() {
    let harness = TransparentHarness::start_http3_rejecting_sessions(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let result = client
        .webtransport_probe(harness.proxy_address, "localhost", "/allow")
        .await;

    assert!(result.is_err());
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_connect_udp_relays_datagrams() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let body = expect_http3(
        &harness,
        client.connect_udp_probe(harness.proxy_address, "localhost", "/allow"),
    )
    .await;

    assert_eq!(body, b"connect-udp-probe");
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
    assert_eq!(harness.h3_origin().request_heads()[0], "CONNECT /allow");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_relays_connect_udp_capsules() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let capsules = expect_http3(
        &harness,
        client.connect_udp_capsule_probe(harness.proxy_address, "localhost", "/allow"),
    )
    .await;

    assert_eq!(capsules.len(), 2);
    assert_eq!(capsules[0].kind, 0);
    assert_eq!(capsules[0].payload, b"\0capsule-probe");
    assert_eq!(capsules[1].kind, 0x21);
    assert_eq!(capsules[1].payload, b"unknown-capsule");

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_rejects_connect_udp_capsules_without_protocol() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    client
        .connect_udp_capsule_probe_without_protocol(harness.proxy_address, "localhost", "/allow")
        .await
        .expect_err("missing Capsule-Protocol must reset the session");

    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_reuses_query_insensitive_approval() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let bodies = client
        .connect_udp_two_streams_probe(
            harness.proxy_address,
            "localhost",
            "/allow",
            "/allow?raw=query",
        )
        .await
        .expect("CONNECT-UDP approval reuse");

    assert_eq!(bodies, [b"route-0".to_vec(), b"route-1".to_vec()]);
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    assert_eq!(events.lock().expect("policy events lock").checks.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_rejects_malformed_connect_udp_capsule() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    client
        .connect_udp_malformed_capsule_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("malformed CONNECT-UDP Capsule Protocol message must reset");

    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_does_not_reuse_connect_udp_approval_for_another_target() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let result = client
        .connect_udp_two_streams_probe(harness.proxy_address, "localhost", "/allow", "/deny")
        .await;

    assert!(result.is_err(), "a different target needs a new approval");
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.checks.len(), 2);

    assert!(
        events
            .checks
            .iter()
            .any(|request| { request.url.to_string().ends_with("/allow") })
    );

    assert!(
        events
            .checks
            .iter()
            .any(|request| { request.url.to_string().ends_with("/deny") })
    );

    drop(events);
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_retries_connect_udp_without_rechecking_policy() {
    let harness =
        TransparentHarness::start_http3_reconnecting_sessions(loopback(IpVersion::V4)).await;

    let client = Http3Client::new(&harness.ca_file());

    let body = client
        .connect_udp_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("CONNECT-UDP session retry");

    assert_eq!(body, b"connect-udp-probe");
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 2);
    let events = harness.policy_events();
    assert_eq!(events.lock().expect("policy events lock").checks.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_routes_concurrent_connect_udp_streams() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let bodies = expect_http3(
        &harness,
        client.connect_udp_two_streams_probe(
            harness.proxy_address,
            "localhost",
            "/allow",
            "/allow-again",
        ),
    )
    .await;

    assert_eq!(bodies, [b"route-0".to_vec(), b"route-1".to_vec()]);
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_rejects_invalid_connect_udp_context() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    client
        .connect_udp_invalid_context_probe(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("invalid CONNECT-UDP context must reset the session");

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_reuses_and_releases_upstream_associations() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    for path in ["/allow", "/allow-again"] {
        let response = harness.http3_request(path).await.expect("HTTP/3 request");
        assert_eq!(response.status(), 200);
        assert_eq!(response.body().await, b"origin-response\n");
    }

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 2);

    // Both exchanges reuse one upstream association, which the proxy then
    // releases once it idles out.
    assert_eq!(harness.h3_origin().connections_opened(), 1);

    wait_for_h3_condition(|| harness.h3_origin().connections_closed() >= 1, 25).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_denied_no_upstream() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    let response = harness
        .http3_request("/deny")
        .await
        .expect("denied request must be answered");

    assert_eq!(response.status(), 403);
    assert_eq!(response.body().await, b"blocked by agent-sandbox policy\n");
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.claims.len(), 1);
    assert_eq!(events.checks.len(), 1);
    assert!(events.checks[0].url.to_string().ends_with("/deny"));
    assert_release_matches_claim(&events);
    drop(events);
    assert_eq!(harness.h3_origin().attempts(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_streaming_is_bounded_and_ordered() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    let mut response = harness
        .http3_request("/stream")
        .await
        .expect("HTTP/3 request");

    assert_eq!(response.status(), 200);

    let first = timeout(Duration::from_secs(10), response.next_chunk())
        .await
        .expect("first chunk timeout")
        .expect("first chunk");

    assert_eq!(first, b"first-chunk");
    std::fs::write(harness.h3_stream_gate(), b"open").expect("open streaming gate");

    let rest = timeout(Duration::from_secs(5), response.body())
        .await
        .expect("remaining body timeout");

    assert_eq!(
        rest,
        b"second-chunk",
        "proxy log:\n{}\norigin log:\n{}",
        std::fs::read_to_string(&harness.proxy_log).unwrap_or_default(),
        std::fs::read_to_string(harness.h3_origin().log_path()).unwrap_or_default()
    );

    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_cancellation_closes_upstream_stream() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    let mut response = harness
        .http3_request("/stream")
        .await
        .expect("HTTP/3 request");

    assert_eq!(response.status(), 200);

    let first = timeout(Duration::from_secs(10), response.next_chunk())
        .await
        .expect("first chunk timeout")
        .expect("first chunk");

    assert_eq!(first, b"first-chunk");
    drop(response);
    std::fs::write(harness.h3_stream_gate(), b"open").expect("open streaming gate");
    wait_for_release(&harness).await;
    wait_for_h3_condition(|| harness.h3_origin().connections_closed() >= 1, 5).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_migration_rebinds_policy_flow() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::with_local_ip(&harness.ca_file(), loopback(IpVersion::V4));
    let gate = harness.h3_stream_gate();

    let body = client
        .request_with_rebind(
            harness.proxy_address,
            "localhost",
            "/stream",
            loopback(IpVersion::V4),
            Some(&gate),
        )
        .await
        .expect("HTTP/3 migration request");

    assert_eq!(body, b"first-chunksecond-chunk");
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.rebinds.len(), 1);
    assert_eq!(events.rebinds[0].source_ip(), loopback(IpVersion::V4));

    assert_eq!(
        events.rebinds[0].destination_ip(),
        harness.h3_origin().address.ip()
    );

    assert_eq!(
        events.rebinds[0].destination_port().get(),
        harness.h3_origin().address.port()
    );

    drop(events);

    // Migrating makes the client retire its first connection ID and the proxy
    // issue a replacement. Both changes must be applied while the association
    // is live, not when teardown drains what is left.
    let log = std::fs::read_to_string(&harness.proxy_log).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();

    let closed = lines
        .iter()
        .position(|line| line.contains("downstream HTTP/3 connection closed"))
        .unwrap_or_else(|| panic!("proxy must log the downstream close\n{log}"));

    assert!(
        lines[..closed]
            .iter()
            .any(|line| line.contains("QUIC connection ID released from policy association")),
        "the retired connection ID must be released before the association closes\n{log}"
    );

    assert!(
        !lines[closed..].iter().any(|line| {
            line.contains("QUIC connection ID bound to policy association")
                || line.contains("QUIC connection ID released from policy association")
        }),
        "no connection-ID change may wait for teardown\n{log}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_tracks_authenticated_connection_ids() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    let response = harness
        .http3_request("/allow")
        .await
        .expect("HTTP/3 request");

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    wait_for_release(&harness).await;
    let log = std::fs::read_to_string(&harness.proxy_log).unwrap_or_default();

    let bound: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("QUIC connection ID bound to policy association"))
        .collect();

    let released: Vec<&str> = log
        .lines()
        .filter(|line| {
            line.contains("QUIC connection ID released from policy association")
                || line.contains("QUIC connection ID removed from policy association")
        })
        .collect();

    assert!(
        !bound.is_empty(),
        "proxy must record bound QUIC connection IDs\n{log}"
    );

    assert!(
        !released.is_empty(),
        "proxy must record QUIC connection-ID releases at teardown\n{log}"
    );

    let stable_ids: BTreeSet<&str> = bound
        .iter()
        .chain(&released)
        .filter_map(|line| line.split("stable_id=").nth(1)?.split_whitespace().next())
        .collect();

    assert_eq!(
        stable_ids.len(),
        1,
        "every CID event must map to one stable connection\n{log}"
    );

    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    let claim_id = format!("{}", events.claims[0].connection_id);
    drop(events);

    for line in &bound {
        assert!(
            line.contains(&format!("connection_id={claim_id}")),
            "bound CID must map to the claimed policy association: {line}"
        );
    }
}

/// The association applies connection-ID changes that arrive while it has
/// nothing else to do: no request, no stream and no address change wakes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_idle_association_applies_connection_id_changes() {
    const RELEASED: &str = "QUIC connection ID released from policy association";

    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;
    let client = Http3Client::new(&harness.ca_file());

    let mut response = client
        .request(harness.proxy_address, "localhost", "/allow")
        .await
        .expect("HTTP/3 request");

    // Read to the end without giving up the connection.
    while response.next_chunk().await.is_some() {}

    let log = || std::fs::read_to_string(&harness.proxy_log).unwrap_or_default();

    // The first round may still find the association busy with the finished
    // request; the later ones find it idle.
    for round in 1..=3 {
        client
            .rotate_connection_ids()
            .expect("rotate connection IDs");

        wait_for_h3_condition(|| log().matches(RELEASED).count() >= round, 5).await;
    }

    let log = log();

    assert!(
        !log.contains("downstream HTTP/3 connection closed"),
        "the connection must still be open\n{log}"
    );

    drop(response);
    wait_for_release(&harness).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_ipv6_allow() {
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V6)).await;

    let response = harness
        .http3_request("/allow")
        .await
        .expect("IPv6 HTTP/3 request");

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    wait_for_release(&harness).await;
    let events = harness.policy_events();
    let events = events.lock().expect("policy events lock");
    assert_eq!(events.claims.len(), 1);

    assert_eq!(
        events.claims[0].flow.protocol(),
        agent_sandbox_core::FlowProtocol::Udp
    );

    assert_eq!(events.claims[0].flow.source_ip(), loopback(IpVersion::V6));

    assert_eq!(
        events.claims[0].flow.destination_ip(),
        harness.h3_origin().address.ip()
    );

    assert_eq!(
        events.claims[0].flow.destination_port().get(),
        harness.h3_origin().address.port()
    );

    assert_release_matches_claim(&events);
    drop(events);
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_downstream_alpn_mismatch_fails_closed() {
    // The proxy advertises only h3; a client offering a different ALPN must
    // fail the handshake instead of falling back to an unadvertised
    // protocol.
    let harness = TransparentHarness::start_http3(loopback(IpVersion::V4)).await;

    let client = Http3Client::with_alpn(&harness.ca_file(), b"http/1.1");

    let result = client
        .request(harness.proxy_address, "localhost", "/allow")
        .await;

    assert!(
        result.is_err(),
        "an ALPN mismatch must fail the QUIC handshake closed"
    );

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_ordinary_tls_fallback_when_no_ech() {
    // The injected DNS serves no HTTPS record for the origin, so the proxy
    // uses ordinary TLS and the identity checks still pass.
    let dns = start_dns(empty_dns_answer()).await;

    let harness = TransparentHarness::start_http3_with_ech_dns(loopback(IpVersion::V4), dns).await;

    let response = harness
        .http3_request("/allow")
        .await
        .expect("HTTP/3 request");

    assert_eq!(response.status(), 200);
    assert_eq!(response.body().await, b"origin-response\n");
    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transparent_http3_upstream_ech_fails_closed() {
    // The origin has no ECH support; an advertised ECH configuration must
    // make the handshake fail closed instead of downgrading to ordinary TLS.
    let root = tempfile::tempdir().expect("temporary directory");

    let state = root.path().join("ech");

    let init = std::process::Command::new(env!("CARGO_BIN_EXE_agent-sandbox-proxy"))
        .args(["--init-ech-state-only", "--ech-state-dir"])
        .arg(&state)
        .status()
        .expect("run ECH state init");

    assert!(init.success());
    let config = std::fs::read(state.join("ech-config-list")).expect("ECH configuration");
    let dns = start_dns(https_answer_with_ech(&config)).await;
    let harness = TransparentHarness::start_http3_with_ech_dns(loopback(IpVersion::V4), dns).await;
    let result = harness.http3_request("/allow").await;

    assert!(
        result.is_err(),
        "ECH offered to a non-ECH origin must fail closed"
    );

    wait_for_release(&harness).await;
    assert_eq!(harness.h3_origin().attempts(), 0);
}

/// Serve one canned `packet` for every query.
async fn start_dns(packet: Vec<u8>) -> std::net::SocketAddr {
    let socket = UdpSocket::bind((loopback(IpVersion::V4), 0))
        .await
        .expect("bind DNS server");

    let address = socket.local_addr().expect("DNS address");

    tokio::spawn(async move {
        let mut buffer = [0_u8; 2_048];

        loop {
            let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                break;
            };

            let _ = socket.send_to(&packet, peer).await;
            let _ = size;
        }
    });

    address
}

fn empty_dns_answer() -> Vec<u8> {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{Name, RecordType},
    };

    let name = Name::from_ascii("localhost.").expect("valid name");
    let mut message = Message::new(0xBEEF, MessageType::Response, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, RecordType::HTTPS));
    message.to_vec().expect("encode DNS answer")
}

fn https_answer_with_ech(config: &[u8]) -> Vec<u8> {
    use hickory_proto::{
        op::{Message, MessageType, OpCode, Query},
        rr::{
            Name, RData, Record, RecordType,
            rdata::{
                HTTPS,
                svcb::{EchConfigList, SVCB, SvcParamKey, SvcParamValue},
            },
        },
    };

    let name = Name::from_ascii("localhost.").expect("valid name");

    let params = vec![(
        SvcParamKey::EchConfigList,
        SvcParamValue::EchConfigList(EchConfigList(config.to_vec())),
    )];

    let https = RData::HTTPS(HTTPS(SVCB::new(1, name.clone(), params)));
    let mut message = Message::new(0xBEEF, MessageType::Response, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name.clone(), RecordType::HTTPS));
    message.add_answer(Record::from_rdata(name, 300, https));
    message.to_vec().expect("encode DNS answer")
}
