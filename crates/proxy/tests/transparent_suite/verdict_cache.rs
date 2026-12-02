//! A repeated request on one flow skips the policyd round trip while policyd's
//! decision generation is known, and not otherwise.

use std::time::Duration;

use tokio::time::{sleep, timeout};

use crate::support::{GenerationMode, Http3Client, IpVersion, TransparentHarness, loopback};

/// The proxy applies a publication within this long of the fake sending it.
const PUBLICATION_SETTLE: Duration = Duration::from_millis(250);

fn checks(harness: &TransparentHarness) -> usize {
    harness
        .policy_events()
        .lock()
        .expect("policy events lock")
        .checks
        .len()
}

/// Wait until the fake has served `count` generation subscriptions and the
/// proxy has had time to apply what they published.
async fn wait_for_subscriptions(harness: &TransparentHarness, count: usize) {
    timeout(Duration::from_secs(10), async {
        while harness.policy.generation_subscriptions() < count {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the proxy subscribes to the decision generation");

    sleep(PUBLICATION_SETTLE).await;
}

async fn started() -> TransparentHarness {
    let harness = TransparentHarness::start_with_generation(
        loopback(IpVersion::V4),
        GenerationMode::Published,
    )
    .await;
    wait_for_subscriptions(&harness, 1).await;
    harness
}

fn assert_ok(response: &[u8]) {
    assert!(
        response.starts_with(b"HTTP/1.1 200 OK"),
        "{}",
        String::from_utf8_lossy(response)
    );
}

fn assert_denied(response: &[u8]) {
    assert!(
        response.starts_with(b"HTTP/1.1 403 Forbidden"),
        "{}",
        String::from_utf8_lossy(response)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_request_on_one_flow_makes_one_check() {
    let harness = started().await;
    let mut client = harness.connect_client().await;

    for _ in 0..3 {
        assert_ok(&client.get("/allow").await);
    }

    assert_eq!(checks(&harness), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_generation_push_makes_the_next_request_check_again_and_a_deny_is_honoured() {
    let harness = started().await;
    let mut client = harness.connect_client().await;

    assert_ok(&client.get("/flip").await);
    assert_ok(&client.get("/flip").await);
    assert_eq!(checks(&harness), 1);

    // Policyd's answer changed, but nothing announced it: the stored allow
    // stands.
    harness.policy.deny_flip_paths();
    assert_ok(&client.get("/flip").await);
    assert_eq!(checks(&harness), 1);

    harness.policy.bump_generation();
    sleep(PUBLICATION_SETTLE).await;
    assert_denied(&client.get("/flip").await);
    assert_eq!(checks(&harness), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scope_allows_are_checked_every_time() {
    let harness = started().await;
    let mut client = harness.connect_client().await;

    for _ in 0..3 {
        assert_ok(&client.get("/once").await);
    }

    assert_eq!(checks(&harness), 3);

    for _ in 0..2 {
        assert_ok(&client.get("/session").await);
    }

    assert_eq!(checks(&harness), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_subscription_disables_the_cache() {
    let harness = started().await;
    let mut client = harness.connect_client().await;

    assert_ok(&client.get("/allow").await);
    assert_ok(&client.get("/allow").await);
    assert_eq!(checks(&harness), 1);

    harness.policy.cut_generation_subscriptions();
    sleep(PUBLICATION_SETTLE).await;

    assert_ok(&client.get("/allow").await);
    assert_ok(&client.get("/allow").await);
    assert_eq!(
        checks(&harness),
        3,
        "nothing is cached while the generation is unknown"
    );

    // The proxy resubscribes with backoff once policyd serves it again.
    harness.policy.restore_generation_subscriptions();
    wait_for_subscriptions(&harness, 2).await;
    assert_ok(&client.get("/allow").await);
    assert_ok(&client.get("/allow").await);
    assert_eq!(checks(&harness), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policyd_that_refuses_the_subscription_gets_every_check() {
    let harness =
        TransparentHarness::start_with_generation(loopback(IpVersion::V4), GenerationMode::Refused)
            .await;
    sleep(PUBLICATION_SETTLE).await;
    let mut client = harness.connect_client().await;

    assert_ok(&client.get("/allow").await);
    assert_ok(&client.get("/allow").await);
    assert_eq!(checks(&harness), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_flow_does_its_own_check() {
    let harness = started().await;
    let mut first = harness.connect_client().await;
    let mut second = harness.connect_client().await;

    assert_ok(&first.get("/allow").await);
    assert_ok(&second.get("/allow").await);
    assert_eq!(checks(&harness), 2);

    assert_ok(&first.get("/allow").await);
    assert_ok(&second.get("/allow").await);
    assert_eq!(checks(&harness), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_past_the_age_limit_is_checked_again() {
    let harness = started().await;
    let mut client = harness.connect_client().await;

    assert_ok(&client.get("/allow").await);
    assert_ok(&client.get("/allow").await);
    assert_eq!(checks(&harness), 1);

    sleep(Duration::from_millis(5_500)).await;
    assert_ok(&client.get("/allow").await);
    assert_eq!(checks(&harness), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_that_arrives_after_a_push_is_not_stored() {
    let harness = started().await;
    let mut client = harness.connect_client().await;

    // The fake holds the answer of a `/pending` check until it is approved.
    let first = client.get("/pending");
    let outcome = async {
        while checks(&harness) < 1 {
            sleep(Duration::from_millis(20)).await;
        }

        harness.policy.bump_generation();
        sleep(PUBLICATION_SETTLE).await;
        harness.policy.approve_pending();
    };
    let (response, ()) = tokio::join!(first, outcome);
    assert_ok(&response);

    let second = client.get("/pending");
    let second_check = async {
        timeout(Duration::from_secs(5), async {
            while checks(&harness) < 2 {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the repeat is checked: the first reply predates the push");

        harness.policy.approve_pending();
    };
    let (response, ()) = tokio::join!(second, second_check);
    assert_ok(&response);
    assert_eq!(checks(&harness), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http3_repeats_make_one_check_until_a_push() {
    let harness = TransparentHarness::start_http3_with_generation(loopback(IpVersion::V4)).await;
    wait_for_subscriptions(&harness, 1).await;
    let client = Http3Client::new(&harness.ca_file());
    let mut session = client
        .session(harness.proxy_address, "localhost")
        .await
        .expect("HTTP/3 session");

    assert_eq!(session.get("/flip").await, Ok(200));
    assert_eq!(session.get("/flip").await, Ok(200));
    assert_eq!(checks(&harness), 1);

    harness.policy.deny_flip_paths();
    harness.policy.bump_generation();
    sleep(PUBLICATION_SETTLE).await;
    assert_eq!(session.get("/flip").await, Ok(403));
    assert_eq!(checks(&harness), 2);
}
