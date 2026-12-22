use std::{
    collections::HashMap,
    io::{BufRead, Write},
    path::Path,
    process::{ChildStdout, Command, Stdio},
    sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc},
};

use agent_sandbox_core::{MAX_REVIEWED_COMMAND_BYTES, graphical_session_env, tool_path};
use serde::Deserialize;
use tokio::sync::Notify;
use tracing::info;

use super::{
    UiCliError,
    prompt::{ApprovalFormRequest, ApprovalFormResult, PromptAction},
    prompt_blocking,
};

const MAX_REVIEW_REQUEST_BYTES: usize = 64 * 1024;
const MAX_REVIEW_RESULT_BYTES: usize = 64 * 1024;
/// A field can hold the whole command under review.
const MAX_REVIEW_VALUE_BYTES: usize = MAX_REVIEWED_COMMAND_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalReviewOutcome<T> {
    Unavailable,
    Cancelled,
    Failed,
    /// The dialog was closed because policyd no longer waits on its prompt.
    Withdrawn,
    /// What the validator made of the accepted form.
    Submitted(T),
}

/// Raised to close a dialog whose prompt policyd no longer waits on.
#[derive(Clone, Debug, Default)]
pub struct Withdrawn(Arc<WithdrawnState>);

#[derive(Debug, Default)]
struct WithdrawnState {
    link: Mutex<DialogLink>,
    woken: Notify,
}

#[derive(Debug, Default)]
struct DialogLink {
    raised: bool,
    lines: Option<mpsc::Sender<ReviewLine>>,
}

impl Withdrawn {
    pub fn raise(&self) {
        let mut link = self.link();
        link.raised = true;
        if let Some(lines) = &link.lines {
            let _ = lines.send(ReviewLine::Withdrawn);
        }
        drop(link);
        self.0.woken.notify_one();
    }

    pub fn is_raised(&self) -> bool {
        self.link().raised
    }

    pub async fn raised(&self) {
        self.0.woken.notified().await;
    }

    fn attach(&self, lines: mpsc::Sender<ReviewLine>) {
        let mut link = self.link();
        if link.raised {
            let _ = lines.send(ReviewLine::Withdrawn);
        }
        link.lines = Some(lines);
    }

    fn link(&self) -> MutexGuard<'_, DialogLink> {
        self.0.link.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Serialises graphical prompts, one prompt UI at a time.
static GRAPHICAL_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Show the Qt review dialog on the blocking pool so it never stalls the
/// runtime. `validate` consumes each allowed or denied form, either accepting
/// it or giving the error the dialog shows before asking again.
pub async fn review<V, T>(
    request: ApprovalFormRequest,
    validate: V,
    withdrawn: Withdrawn,
) -> Result<ApprovalReviewOutcome<T>, UiCliError>
where
    V: Fn(PromptAction, ApprovalFormResult) -> Result<T, &'static str> + Send + 'static,
    T: Send + 'static,
{
    prompt_blocking(move || review_approval(&request, &validate, &withdrawn)).await
}

fn review_approval<T>(
    request: &ApprovalFormRequest,
    validate: &impl Fn(PromptAction, ApprovalFormResult) -> Result<T, &'static str>,
    withdrawn: &Withdrawn,
) -> ApprovalReviewOutcome<T> {
    if std::env::var("AGENT_SANDBOX_UI_PREFER_GRAPHICAL").as_deref() != Ok("1")
        && std::env::var("WAYLAND_DISPLAY").is_err()
        && std::env::var("DISPLAY").is_err()
    {
        return ApprovalReviewOutcome::Unavailable;
    }

    let mut env: HashMap<String, String> = std::env::vars().collect();
    let uid = nix::unistd::getuid().as_raw();
    if uid > 0 {
        env.extend(graphical_session_env(uid, env.get("HOME").map(Path::new)));
    }
    if env.get("AGENT_SANDBOX_UI_BACKEND").map(String::as_str) == Some("none") {
        return ApprovalReviewOutcome::Unavailable;
    }

    let binary = env
        .get("AGENT_SANDBOX_QT_DIALOG")
        .filter(|p| Path::new(p).is_file())
        .cloned()
        .or_else(|| tool_path("AGENT_SANDBOX_QT_DIALOG", "agent-sandbox-qt-dialog"));
    let Some(binary) = binary else {
        info!("no graphical backend available; use agent-sandbox-approve");
        return ApprovalReviewOutcome::Unavailable;
    };

    qt_dialog_review(&binary, request, &env, validate, withdrawn)
}

struct SpawnedQtDialog(std::process::Child);

impl SpawnedQtDialog {
    fn wait_status(mut self) -> std::io::Result<std::process::ExitStatus> {
        drop(self.0.stdin.take());
        self.0.wait()
    }
}

impl Drop for SpawnedQtDialog {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        // A reaped helper reports its status here, so only a live one is
        // killed.
        if matches!(self.0.try_wait(), Ok(None)) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

enum ReviewLine {
    Line(String),
    Closed,
    ReadFailed,
    Withdrawn,
}

fn read_review_lines(stdout: ChildStdout, sender: mpsc::Sender<ReviewLine>) {
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        loop {
            let mut line = String::new();
            let event = match reader.read_line(&mut line) {
                Ok(0) => ReviewLine::Closed,
                Ok(_) => ReviewLine::Line(line),
                Err(_) => ReviewLine::ReadFailed,
            };
            let last = !matches!(event, ReviewLine::Line(_));
            if sender.send(event).is_err() || last {
                return;
            }
        }
    });
}

fn qt_dialog_review<T>(
    binary: &str,
    request: &ApprovalFormRequest,
    env: &HashMap<String, String>,
    validate: &impl Fn(PromptAction, ApprovalFormResult) -> Result<T, &'static str>,
    withdrawn: &Withdrawn,
) -> ApprovalReviewOutcome<T> {
    let Ok(mut encoded) = serde_json::to_vec(&request.to_json()) else {
        return ApprovalReviewOutcome::Failed;
    };
    encoded.push(b'\n');
    if encoded.len() > MAX_REVIEW_REQUEST_BYTES {
        return ApprovalReviewOutcome::Failed;
    }

    let _turn = GRAPHICAL_LOCK.blocking_lock();
    if withdrawn.is_raised() {
        return ApprovalReviewOutcome::Withdrawn;
    }

    let Ok(child) = Command::new(binary)
        .arg("--review")
        .envs(env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return ApprovalReviewOutcome::Failed;
    };

    // Dropping the dialog on any return below kills and reaps the helper.
    let mut dialog = SpawnedQtDialog(child);
    let (Some(stdout), Some(stdin)) = (dialog.0.stdout.take(), dialog.0.stdin.as_mut()) else {
        return ApprovalReviewOutcome::Failed;
    };
    if stdin.write_all(&encoded).is_err() || stdin.flush().is_err() {
        return ApprovalReviewOutcome::Failed;
    }
    let (sender, lines) = mpsc::channel();
    withdrawn.attach(sender.clone());
    read_review_lines(stdout, sender);

    loop {
        let line = match lines.recv().unwrap_or(ReviewLine::ReadFailed) {
            ReviewLine::Line(line) => line,
            ReviewLine::Closed => {
                return match dialog.wait_status() {
                    Ok(status) if status.success() => ApprovalReviewOutcome::Cancelled,
                    _ => ApprovalReviewOutcome::Failed,
                };
            }
            ReviewLine::ReadFailed => return ApprovalReviewOutcome::Failed,
            ReviewLine::Withdrawn => return ApprovalReviewOutcome::Withdrawn,
        };

        let Some(result) = parse_review_result(line.as_bytes()) else {
            return ApprovalReviewOutcome::Failed;
        };
        let Some(stdin) = dialog.0.stdin.as_mut() else {
            return ApprovalReviewOutcome::Failed;
        };

        let write_line = |stdin: &mut std::process::ChildStdin, line: &str| {
            writeln!(stdin, "{line}").is_ok() && stdin.flush().is_ok()
        };
        // Cancel exits without validation. Deny with a persistent scope still
        // needs a valid target to create the deny rule.
        let accepted = match result
            .action
            .map(|action| validate(action, result))
            .transpose()
        {
            Ok(accepted) => accepted,
            Err(error) => {
                let response = serde_json::json!({"valid": false, "error": error});
                if !write_line(stdin, &response.to_string()) {
                    return ApprovalReviewOutcome::Failed;
                }
                continue;
            }
        };
        if !write_line(stdin, r#"{"valid":true}"#) {
            return ApprovalReviewOutcome::Failed;
        }
        return match dialog.wait_status() {
            Ok(status) if status.success() => accepted.map_or(
                ApprovalReviewOutcome::Cancelled,
                ApprovalReviewOutcome::Submitted,
            ),
            _ => ApprovalReviewOutcome::Failed,
        };
    }
}

fn parse_review_result(raw: &[u8]) -> Option<ApprovalFormResult> {
    #[derive(Deserialize)]
    struct WireResult {
        action: String,
        scope: String,
        values: HashMap<String, String>,
    }
    if raw.len() > MAX_REVIEW_RESULT_BYTES {
        return None;
    }
    let wire: WireResult = serde_json::from_slice(raw).ok()?;
    let action = match wire.action.as_str() {
        "allow" => Some(PromptAction::Allow),
        "deny" => Some(PromptAction::Deny),
        "cancel" => None,
        _ => return None,
    };
    let scope = wire.scope.parse().ok()?;
    if wire.values.len() > 16
        || wire
            .values
            .iter()
            .any(|(k, v)| k.is_empty() || k.len() > 64 || v.len() > MAX_REVIEW_VALUE_BYTES)
    {
        return None;
    }
    Some(ApprovalFormResult {
        action,
        scope,
        values: wire.values,
    })
}
