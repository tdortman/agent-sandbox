use std::{net::SocketAddr, os::fd::AsRawFd};

use agent_sandbox_core::NetworkOwnership;
use agent_sandbox_syscall_broker::{
    AddfdFailure, Entry, FilesystemMutation, FilesystemTarget, PendingNotif,
    PersistentPolicyClient, Received, Resolver, ResourceCapture, SECCOMP_USER_NOTIF_FLAG_CONTINUE,
    SeccompNotif, SyscallTarget, is_transient_tracee_io_err, notification_arch_valid,
    reopen_held_terminal, target_from_notification_with,
};
use tracing::{debug, info, warn};

#[derive(Debug)]
pub struct NetworkPolicyBypass {
    pub ownership: NetworkOwnership,
    pub dns_endpoint: Option<SocketAddr>,
}

fn respond_errno(pending: PendingNotif, errno: i32) {
    super::log_notification_response(pending.send_response(0, -errno, 0));
}

fn respond_continue(pending: PendingNotif) {
    super::log_notification_response(pending.send_response(0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE));
}

/// Dispatch one seccomp notification. Returns `true` when policyd answered it.
pub async fn dispatch_notification_with_mode(
    shared: &super::Shared,
    client: &mut PersistentPolicyClient,
    received: Received,
) -> bool {
    let Received { notif, pending } = received;
    if !notification_arch_valid(&notif) {
        warn!(
            arch = notif.data.arch,
            native = agent_sandbox_syscall::policy::AUDIT_ARCH_NATIVE,
            "seccomp notification arch mismatch; denying"
        );
        respond_errno(pending, libc::EACCES);
        return false;
    }

    // Proxy mode bypasses every INET target whatever its scheme (see
    // `NetworkOwnership::syscall_gate_skips`), so skip the socket type lookup.
    let target = match target_from_notification_with(
        &shared.resolver,
        &notif,
        !shared.network_policy.ownership.proxy_mode,
        shared.creation,
    ) {
        Ok(Some(target)) => target,
        Ok(None) => {
            respond_continue(pending);
            return false;
        }
        Err(error) if is_transient_tracee_io_err(&error) => {
            debug!(error = %error, syscall = notif.data.nr, pid = notif.pid, "could not read tracee syscall args; continuing");
            respond_continue(pending);
            return false;
        }
        Err(error) => {
            if super::is_open_family_syscall(notif.data.nr) {
                info!(error = %error, syscall = notif.data.nr, pid = notif.pid, "failed to classify open-family syscall; denying before fanotify");
            } else {
                warn!(error = %error, syscall = notif.data.nr, pid = notif.pid, "failed to read or parse syscall target; denying");
            }
            respond_errno(pending, libc::EACCES);
            return false;
        }
    };

    let session = shared.sandbox_session_id.as_deref();
    match target {
        SyscallTarget::Errno(errno) => {
            // `O_CREAT|O_EXCL` on a held lock file fails this way all the time.
            if super::is_open_family_syscall(notif.data.nr) && errno != libc::EEXIST {
                info!(
                    syscall = notif.data.nr,
                    errno,
                    pid = notif.pid,
                    "denying open-family syscall before fanotify"
                );
            } else {
                debug!(
                    syscall = notif.data.nr,
                    errno, "completing syscall with errno"
                );
            }
            respond_errno(pending, errno);
            false
        }
        SyscallTarget::Network(target) => {
            // The configured DNS forwarder is sandbox infrastructure; proxy
            // mode delegates every TCP and UDP target to the packet filter.
            if shared
                .network_policy
                .ownership
                .syscall_gate_skips(target.address, shared.network_policy.dns_endpoint)
            {
                respond_continue(pending);
                return false;
            }
            if client
                .check_target(target, session, notif.pid, shared.timeout)
                .await
            {
                respond_continue(pending);
            } else {
                respond_errno(pending, libc::EACCES);
            }
            true
        }
        SyscallTarget::Resource(target) => {
            // The broker must be able to service the policy RPC that authorizes
            // every other notification; routing this connect through policy
            // would deadlock the gate.
            if super::is_policy_socket_bypass(&shared.resolver, &target, &shared.policy_socket) {
                debug!("bypassing policy socket (infrastructure connect)");
                respond_continue(pending);
                return false;
            }
            // The tracee reopening a terminal it already holds needs no policy
            // decision; see `reopen_held_terminal`.
            if let ResourceCapture::Device(device) = &target.capture
                && let Some(fd) =
                    reopen_held_terminal(&shared.resolver, notif.pid, &target.path, device)
            {
                let cloexec = device.flags & libc::O_CLOEXEC != 0;
                if let Err(AddfdFailure { error, pending }) =
                    pending.send_addfd(fd.as_raw_fd(), cloexec)
                {
                    let errno = error.raw_os_error().unwrap_or(libc::EACCES);
                    info!(error = %error, errno, pid = notif.pid, "installing reopened terminal failed");
                    respond_errno(pending, errno);
                }
                return false;
            }
            match client
                .check_resource(&target, session, notif.pid, shared.timeout)
                .await
            {
                Ok(reply) if reply.verdict.allowed => {
                    if let Err(err) =
                        super::emulate::resource(&shared.resolver, pending, &notif, &target)
                    {
                        let errno = err.raw_os_error().unwrap_or(libc::EACCES);
                        if matches!(target.capture, ResourceCapture::Device(_)) {
                            info!(error = %err, errno, path = %target.path.display(), pid = notif.pid, "device open emulation failed in syscall broker before fanotify");
                        } else {
                            debug!(error = %err, errno, target = ?target, "resource emulation failed");
                        }
                    }
                }
                Ok(reply) => {
                    info!(target = ?target, source = ?reply.verdict.source, error = ?reply.error, "resource syscall denied by policy");
                    respond_errno(pending, libc::EACCES);
                }
                Err(error) => {
                    warn!(target = ?target, error = %error, "resource policy RPC failed");
                    respond_errno(pending, libc::EACCES);
                }
            }
            true
        }
        SyscallTarget::Filesystem(target) => {
            // The local copy of policyd's filesystem policy covers the target,
            // so its emulation needs no policyd round trip.
            let local = shared.local_filesystem.allows_all(&target.checks);
            if !local {
                // The kernel refuses an existing name whatever the policy
                // says, so it must not raise a prompt.
                if target.operation.new_name().is_some_and(Entry::exists) {
                    respond_errno(pending, libc::EEXIST);
                    return false;
                }
                for check in &target.checks {
                    match client
                        .check_filesystem(
                            &check.path,
                            check.access,
                            session,
                            notif.pid,
                            shared.timeout,
                        )
                        .await
                    {
                        Ok(reply) if reply.verdict.allowed => {}
                        Ok(reply) => {
                            info!(path = %reply.path.display(), access = ?reply.access, source = ?reply.verdict.source, error = ?reply.error, "filesystem syscall denied by policy");
                            respond_errno(pending, libc::EACCES);
                            return true;
                        }
                        Err(error) => {
                            warn!(path = %check.path.display(), access = ?check.access, error = %error, "filesystem policy RPC failed");
                            respond_errno(pending, libc::EACCES);
                            return true;
                        }
                    }
                }
            }
            if matches!(target.operation, FilesystemMutation::Create { .. }) {
                // The open can wait on the fanotify gate or a FUSE server, and
                // either may need this worker to answer another notification.
                let resolver = shared.resolver.clone();
                tokio::task::spawn_blocking(move || {
                    emulate_filesystem(&resolver, pending, &notif, &target);
                });
            } else {
                emulate_filesystem(&shared.resolver, pending, &notif, &target);
            }
            !local
        }
    }
}

fn emulate_filesystem(
    resolver: &Resolver,
    pending: PendingNotif,
    notif: &SeccompNotif,
    target: &FilesystemTarget,
) {
    if let Err(err) = super::emulate::filesystem_mutation(resolver, pending, notif, target) {
        warn!(error = %err, target = ?target, "filesystem mutation emulation failed");
    }
}
