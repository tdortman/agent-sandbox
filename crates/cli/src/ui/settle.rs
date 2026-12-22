//! Settlement driver: take a pending request from prompt to policyd reply.

use std::{borrow::Cow, time::Duration};

use agent_sandbox_core::{
    ApprovalScope, ApprovalTarget, RequestContext, RpcReply, RpcRequest, UiPush,
};
use tracing::{info, warn};

use super::{
    UiCliError,
    dialog::{self, ApprovalReviewOutcome, Withdrawn},
    kinds,
    prompt::{ApprovalFormResult, ClientContext, Prompt, PromptAction, trimmed},
};
use crate::output::emit;

/// Settle `push` unless policyd no longer waits on it.
///
/// # Errors
/// Returns [`UiCliError`] when a dialog cannot run or RPC communication fails.
pub async fn handle_push(
    client: &ClientContext<'_>,
    push: UiPush<'static>,
    withdrawn: Withdrawn,
) -> Result<(), UiCliError> {
    if !is_still_pending(client, &push).await {
        info!("skipping prompt already settled by an earlier decision");
        return Ok(());
    }
    let Some(Prompt {
        origin,
        review,
        parse_target,
    }) = kinds::prompt_for(client, push)
    else {
        return Ok(());
    };

    let session_available = client.session_id.is_some();
    let package_available = origin.package.is_some();
    let validator = move |action, mut res: ApprovalFormResult| {
        if !res.scope.is_available(session_available, package_available) {
            return Err("This scope is not available.");
        }
        let comment = res
            .scope
            .is_persistent()
            .then(|| res.values.remove("comment"))
            .flatten()
            .map(trimmed)
            .filter(|c| !c.is_empty());
        let target = if res.scope == ApprovalScope::Once {
            None
        } else {
            Some(parse_target(&mut res).ok_or("The rule does not match the request.")?)
        };
        Ok(Decision {
            action,
            scope: res.scope,
            target,
            comment,
        })
    };

    let decision = match dialog::review(review, validator, withdrawn).await? {
        ApprovalReviewOutcome::Submitted(decision) => Some(decision),
        ApprovalReviewOutcome::Cancelled
        | ApprovalReviewOutcome::Unavailable
        | ApprovalReviewOutcome::Failed => None,
        ApprovalReviewOutcome::Withdrawn => {
            info!("closed prompt policyd no longer waits on");
            return Ok(());
        }
    };

    let mut ctx = RequestContext::from(&origin.paths);
    ctx.sandbox_session_id = origin.sandbox_session_id;

    let Some(Decision {
        action,
        scope,
        target,
        comment,
    }) = decision
    else {
        info!(request_id = %origin.id, "prompt cancelled by user; sending one-time deny");
        let req = RpcRequest::Deny {
            id: origin.id,
            scope: ApprovalScope::Once,
            session_id: None,
            target: None,
            comment: None,
            ctx,
        };
        if let Err(err) =
            agent_sandbox_core::policy_rpc(client.socket, req, Duration::from_mins(1)).await
        {
            notify(format_args!("agent-sandbox: cancel-deny failed ({err})\n"));
        }
        return Ok(());
    };

    let noun = match action {
        PromptAction::Allow => "approval",
        PromptAction::Deny => "deny",
    };
    if scope.needs_session() && client.session_id.is_none() {
        return Err(UiCliError::Register(format!(
            "session {noun} unavailable (policy UI not connected yet)"
        )));
    }
    let session_id = client.session_id.map(str::to_owned);
    let req = match action {
        PromptAction::Allow => RpcRequest::Approve {
            id: origin.id,
            scope,
            session_id,
            target,
            comment,
            ctx,
        },
        PromptAction::Deny => RpcRequest::Deny {
            id: origin.id,
            scope,
            session_id,
            target,
            comment,
            ctx,
        },
    };
    match agent_sandbox_core::policy_rpc(client.socket, req, Duration::from_mins(1)).await? {
        RpcReply::Error(e) => {
            return Err(UiCliError::Register(format!("{noun} failed ({})", e.error)));
        }
        RpcReply::ScopeAction(s) => {
            if let Some(p) = s.path() {
                notify(format_args!("Project policy saved to {}.\n", p.display()));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Tell the person who started the UI, on stderr.
fn notify(text: std::fmt::Arguments<'_>) {
    if let Err(error) = emit(std::io::stderr(), text) {
        warn!(%error, "cannot write to stderr");
    }
}

struct Decision {
    action: PromptAction,
    scope: ApprovalScope,
    target: Option<ApprovalTarget>,
    comment: Option<String>,
}

/// Returns false only when policyd positively reports the request is gone.
async fn is_still_pending(client: &ClientContext<'_>, push: &UiPush<'_>) -> bool {
    let mut ctx = RequestContext::from(client.paths);
    ctx.sandbox_session_id = client.sandbox_session_id.map(Cow::Borrowed);

    match agent_sandbox_core::policy_rpc(
        client.socket,
        RpcRequest::Status { ctx },
        Duration::from_secs(10),
    )
    .await
    {
        Ok(RpcReply::Status(status)) => status.pending.iter().any(|p| push.is_for(p)),
        Ok(reply) => {
            warn!(?reply, "unexpected status reply");
            true
        }
        Err(err) => {
            warn!(error = %err, "pending status check failed");
            true
        }
    }
}
