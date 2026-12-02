//! Policyd's decision generation, as nfq knows it.
//!
//! Policyd publishes a value that changes whenever an answer it gave earlier
//! could come out differently. nfq replays an allow from the verdict cache
//! only while it holds that value: every publication that differs from the
//! known one, and the loss of the subscription, retire every cached verdict.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use agent_sandbox_core::{RpcConnection, RpcMessage, RpcReply, RpcRequest};
use tracing::{debug, warn};

use crate::{flow::NfqState, verdict_cache::VerdictCache};

/// Wait before the first resubscription, doubled up to the maximum while
/// policyd stays unreachable.
const RESUBSCRIBE_BACKOFF_MIN: Duration = Duration::from_millis(200);
const RESUBSCRIBE_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// The generation policyd last published on the live subscription.
///
/// `None` from the start until the first publication, and again from the loss
/// of the subscription until the next one.
#[derive(Debug, Default)]
pub struct DecisionGeneration {
    known: Mutex<Option<u64>>,
}

impl DecisionGeneration {
    /// The known generation, or `None` while it is unknown.
    pub fn known(&self) -> Option<u64> {
        *self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Set the known generation and return the previous one.
    pub fn replace(&self, generation: Option<u64>) -> Option<u64> {
        std::mem::replace(
            &mut *self.known.lock().unwrap_or_else(PoisonError::into_inner),
            generation,
        )
    }
}

/// Keep `state`'s known generation equal to what policyd publishes on a
/// subscription of its own, for as long as nfq runs.
///
/// When the subscription ends the generation becomes unknown and the verdict
/// cache is retired; the subscription is retried with backoff.
pub async fn follow<V: VerdictCache + 'static>(state: Arc<NfqState<V>>, socket: PathBuf) -> ! {
    let mut backoff = RESUBSCRIBE_BACKOFF_MIN;

    loop {
        if read_publications(&state, &socket).await {
            backoff = RESUBSCRIBE_BACKOFF_MIN;
        }

        state.lose_decision_generation();
        warn!("decision generation subscription ended; resubscribing");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(RESUBSCRIBE_BACKOFF_MAX);
    }
}

/// Apply each generation policyd publishes on one subscription until it ends.
/// Returns whether policyd published any.
async fn read_publications<V: VerdictCache>(state: &NfqState<V>, socket: &Path) -> bool {
    let Ok(mut connection) = RpcConnection::connect(socket).await else {
        return false;
    };

    let request = RpcRequest::SubscribeDecisionGeneration {
        proxy_session: None,
    };

    if connection.write_request(&request).await.is_err() {
        return false;
    }

    let mut published = false;

    loop {
        match connection.read_message().await {
            Ok(RpcMessage::Reply(RpcReply::DecisionGeneration { generation })) => {
                if let Err(error) = state.adopt_decision_generation(generation) {
                    warn!(%error, "cannot retire cached verdicts for a new decision generation");
                    return published;
                }

                published = true;
            }
            // An older policyd answers the subscription with an error.
            Ok(RpcMessage::Reply(reply)) => {
                debug!(?reply, "policyd does not publish a decision generation");
                return published;
            }
            Err(_) => return published,
            Ok(_) => {}
        }
    }
}

/// A fake policyd socket that publishes generations on demand.
#[cfg(test)]
pub mod fake_policyd {
    use std::{
        path::{Path, PathBuf},
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use agent_sandbox_core::{RpcMessage, RpcReply};
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixListener,
        sync::mpsc,
        task::JoinHandle,
    };

    enum Command {
        Publish(u64),
        Hangup,
        Reply(Box<RpcReply>),
    }

    /// Accepts subscriptions on a socket of its own. A subscription gets
    /// nothing until the test publishes.
    pub struct FakePolicyd {
        pub path: PathBuf,
        subscriptions: Arc<AtomicUsize>,
        commands: mpsc::UnboundedSender<Command>,
        task: JoinHandle<()>,
    }

    impl FakePolicyd {
        pub fn start(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "agent-sandbox-nfq-{name}-{}.sock",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).expect("bind fake policyd");
            let subscriptions = Arc::new(AtomicUsize::new(0));
            let (commands, mut inbox) = mpsc::unbounded_channel();
            let counted = Arc::clone(&subscriptions);

            let task = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };

                    let (reader, mut writer) = stream.into_split();
                    let mut line = String::new();

                    if BufReader::new(reader).read_line(&mut line).await.is_err() {
                        continue;
                    }

                    assert_eq!(
                        line.trim(),
                        r#"{"op":"subscribe_decision_generation"}"#,
                        "root peers subscribe without a proxy session"
                    );
                    counted.fetch_add(1, Ordering::SeqCst);

                    while let Some(command) = inbox.recv().await {
                        // An error reply ends the subscription.
                        let closes = matches!(command, Command::Reply(_));
                        let reply = match command {
                            Command::Publish(generation) => {
                                RpcReply::DecisionGeneration { generation }
                            }
                            Command::Reply(reply) => *reply,
                            Command::Hangup => break,
                        };

                        let line = RpcMessage::Reply(reply)
                            .encode_line()
                            .expect("encode reply");

                        if writer.write_all(line.as_bytes()).await.is_err() || closes {
                            break;
                        }
                    }
                }
            });

            Self {
                path,
                subscriptions,
                commands,
                task,
            }
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        /// Write a generation on the live subscription.
        pub fn publish(&self, generation: u64) {
            self.commands
                .send(Command::Publish(generation))
                .expect("fake policyd running");
        }

        /// Answer the subscription with `reply`, as an older policyd would.
        pub fn reply(&self, reply: RpcReply) {
            self.commands
                .send(Command::Reply(Box::new(reply)))
                .expect("fake policyd running");
        }

        /// Close the live subscription.
        pub fn hang_up(&self) {
            self.commands
                .send(Command::Hangup)
                .expect("fake policyd running");
        }

        /// Subscriptions accepted so far.
        pub fn subscriptions(&self) -> usize {
            self.subscriptions.load(Ordering::SeqCst)
        }
    }

    impl Drop for FakePolicyd {
        fn drop(&mut self) {
            self.task.abort();
            let _ = std::fs::remove_file(&self.path);
        }
    }
}
