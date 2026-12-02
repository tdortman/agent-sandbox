use std::{io, path::Path, time::Duration};

use agent_sandbox_core::{FileAccess, FilesystemCheckReply, ResourceCheckReply, VerdictSource};
use agent_sandbox_syscall_broker::{
    FilesystemTarget, PersistentPolicyClient, Resolver, ResourceTarget, SeccompNotif,
    SyscallTarget, target_from_notification_with,
};

/// Facts extracted from a raw seccomp notification before policy evaluation.
#[derive(Debug)]
pub enum NormalizedNotification {
    Target { target: SyscallTarget },
    Continue,
    ClassificationFailure { error: io::Error, transient: bool },
}

impl NormalizedNotification {
    #[cfg(test)]
    pub const fn continue_() -> Self {
        Self::Continue
    }

    pub fn classification_failure(error: io::Error) -> Self {
        let transient = agent_sandbox_syscall_broker::is_transient_tracee_io_err(&error);
        Self::ClassificationFailure { error, transient }
    }
}

/// Convert a kernel notification into policy-independent facts.
pub fn normalize(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
) -> Result<NormalizedNotification, io::Error> {
    target_from_notification_with(resolver, notif, resolve_scheme).map(|target| {
        target.map_or(NormalizedNotification::Continue, |target| {
            NormalizedNotification::Target { target }
        })
    })
}

/// Semantic actions emitted by policy routing.
#[derive(Debug)]
pub enum ResponsePlan {
    /// Let the kernel run the syscall: nothing gates it.
    Continue,

    /// Let the kernel run the policy-socket connect the broker itself needs.
    ContinuePolicySocket,

    /// The tracee is gone, so its memory was unreadable; let the kernel run
    /// the syscall and fail it itself.
    ContinueTransient,

    DenyErrno {
        errno: i32,
    },

    EmulateResource {
        target: ResourceTarget,
    },

    /// Install a descriptor the broker opened, completing the syscall.
    InstallFd {
        fd: std::os::fd::OwnedFd,
        cloexec: bool,
    },

    EmulateFilesystem {
        target: FilesystemTarget,
    },

    ResourcePolicyDenied {
        target: ResourceTarget,
        source: VerdictSource,
        error: Option<String>,
    },

    ResourceRpcFailure {
        target: ResourceTarget,
        error: String,
    },

    FilesystemPolicyDenied {
        path: std::path::PathBuf,
        access: FileAccess,
        source: VerdictSource,
        error: Option<String>,
    },

    FilesystemRpcFailure {
        path: std::path::PathBuf,
        access: FileAccess,
        error: String,
    },
}

impl ResponsePlan {
    pub const fn deny(errno: i32) -> Self {
        Self::DenyErrno { errno }
    }

    pub const fn emulate_resource(target: ResourceTarget) -> Self {
        Self::EmulateResource { target }
    }

    pub const fn emulate_filesystem(target: FilesystemTarget) -> Self {
        Self::EmulateFilesystem { target }
    }
}

pub async fn decide(
    client: &mut PersistentPolicyClient,
    sandbox_session_id: Option<&str>,
    pid: u32,
    timeout: Duration,
    facts: NormalizedNotification,
) -> ResponsePlan {
    match facts {
        NormalizedNotification::Continue => ResponsePlan::Continue,

        NormalizedNotification::ClassificationFailure {
            transient: true, ..
        } => ResponsePlan::ContinueTransient,

        NormalizedNotification::Target {
            target: SyscallTarget::Errno(errno),
        } => ResponsePlan::deny(errno),

        NormalizedNotification::ClassificationFailure {
            transient: false, ..
        } => ResponsePlan::deny(libc::EACCES),

        NormalizedNotification::Target {
            target: SyscallTarget::Network(target),
        } => ResponsePlan::plan_network(
            client
                .check_target(&target, sandbox_session_id.map(str::to_owned), pid, timeout)
                .await,
        ),

        NormalizedNotification::Target {
            target: SyscallTarget::Resource(target),
        } => {
            let reply = client
                .check_resource(&target, sandbox_session_id.map(str::to_owned), pid, timeout)
                .await;
            resource_plan(target, reply)
        }

        NormalizedNotification::Target {
            target: SyscallTarget::Filesystem(target),
        } => {
            for check in &target.checks {
                if let FilesystemDecision::Plan(plan) = filesystem_plan(
                    &check.path,
                    check.access,
                    client
                        .check_filesystem(
                            &check.path,
                            check.access,
                            sandbox_session_id.map(str::to_owned),
                            pid,
                            timeout,
                        )
                        .await,
                ) {
                    return plan;
                }
            }
            ResponsePlan::emulate_filesystem(target)
        }
    }
}

fn resource_plan(target: ResourceTarget, reply: io::Result<ResourceCheckReply>) -> ResponsePlan {
    match reply {
        Ok(reply) if reply.verdict.allowed => ResponsePlan::emulate_resource(target),

        Ok(reply) => ResponsePlan::ResourcePolicyDenied {
            target,
            source: reply.verdict.source,
            error: reply.error,
        },

        Err(error) => ResponsePlan::ResourceRpcFailure {
            target,
            error: error.to_string(),
        },
    }
}

/// What one filesystem check means for the syscall.
#[derive(Debug)]
enum FilesystemDecision {
    /// The check passed; the remaining checks decide.
    Allow,

    /// The check failed; answer the syscall with this plan.
    Plan(ResponsePlan),
}

fn filesystem_plan(
    path: &Path,
    access: FileAccess,
    reply: io::Result<FilesystemCheckReply>,
) -> FilesystemDecision {
    match reply {
        Ok(reply) if reply.verdict.allowed => FilesystemDecision::Allow,

        Ok(reply) => FilesystemDecision::Plan(ResponsePlan::FilesystemPolicyDenied {
            path: reply.path,
            access: reply.access,
            source: reply.verdict.source,
            error: reply.error,
        }),

        Err(error) => FilesystemDecision::Plan(ResponsePlan::FilesystemRpcFailure {
            path: path.to_path_buf(),
            access,
            error: error.to_string(),
        }),
    }
}

impl ResponsePlan {
    const fn plan_network(allowed: bool) -> Self {
        if allowed {
            Self::Continue
        } else {
            Self::deny(libc::EACCES)
        }
    }
}

pub fn normalize_or_failure(
    resolver: &Resolver,
    notif: &SeccompNotif,
    resolve_scheme: bool,
) -> NormalizedNotification {
    match normalize(resolver, notif, resolve_scheme) {
        Ok(facts) => facts,

        Err(error) => NormalizedNotification::classification_failure(error),
    }
}

#[cfg(test)]
mod tests {
    use std::{io, os::fd::OwnedFd, path::Path, time::Duration};

    use agent_sandbox_core::{
        DeviceAccess, FileAccess, FilesystemCheckReply, ResourceAccess, ResourceCheckReply,
        ResourceKind, Verdict, VerdictSource, policy::FilesystemCheck,
    };
    use agent_sandbox_syscall_broker::{
        DeviceCapture, FilesystemMutation, FilesystemTarget, PersistentPolicyClient,
        ResourceCapture, ResourceTarget, SyscallTarget,
    };

    use super::{
        FilesystemDecision, NormalizedNotification, ResponsePlan, decide, filesystem_plan,
        resource_plan,
    };

    fn resource_target() -> ResourceTarget {
        ResourceTarget {
            kind: ResourceKind::Device,
            path: "/dev/example".into(),
            access: ResourceAccess::Device(DeviceAccess::Read),
            capture: ResourceCapture::Device(DeviceCapture {
                pinned: nix::fcntl::open(
                    "/dev/null",
                    nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_CLOEXEC,
                    nix::sys::stat::Mode::empty(),
                )
                .expect("pin /dev/null"),
                flags: 0,
                mode: 0,
            }),
        }
    }

    fn filesystem_target() -> FilesystemTarget {
        FilesystemTarget {
            checks: vec![FilesystemCheck {
                path: "/tmp/example".into(),
                access: FileAccess::Write,
            }],
            operation: FilesystemMutation::Ftruncate {
                fd: OwnedFd::from(std::fs::File::open("/dev/null").expect("dev null exists")),
                len: 0,
            },
        }
    }

    #[tokio::test]
    async fn decision_routes_policy_independent_facts() {
        let mut client = PersistentPolicyClient::new("/tmp/agent-sandbox-test-policy.sock");

        assert!(matches!(
            decide(
                &mut client,
                None,
                0,
                Duration::from_secs(1),
                NormalizedNotification::continue_(),
            )
            .await,
            ResponsePlan::Continue
        ));

        assert!(matches!(
            decide(
                &mut client,
                None,
                0,
                Duration::from_secs(1),
                NormalizedNotification::Target {
                    target: SyscallTarget::Errno(libc::ENOSYS),
                },
            )
            .await,
            ResponsePlan::DenyErrno {
                errno: libc::ENOSYS
            }
        ));

        assert!(matches!(
            decide(
                &mut client,
                None,
                0,
                Duration::from_secs(1),
                NormalizedNotification::classification_failure(io::Error::from_raw_os_error(
                    libc::EINVAL
                )),
            )
            .await,
            ResponsePlan::DenyErrno {
                errno: libc::EACCES
            }
        ));

        for errno in [libc::EPERM, libc::EACCES] {
            assert!(
                matches!(
                    decide(
                        &mut client,
                        None,
                        0,
                        Duration::from_secs(1),
                        NormalizedNotification::classification_failure(
                            io::Error::from_raw_os_error(errno)
                        ),
                    )
                    .await,
                    ResponsePlan::DenyErrno {
                        errno: libc::EACCES
                    }
                ),
                "unreadable tracee memory ({errno}) must deny"
            );
        }

        assert!(matches!(
            decide(
                &mut client,
                None,
                0,
                Duration::from_secs(1),
                NormalizedNotification::classification_failure(io::Error::from_raw_os_error(
                    libc::ESRCH
                )),
            )
            .await,
            ResponsePlan::ContinueTransient
        ));
    }

    #[test]
    fn network_verdict_maps_to_plan() {
        assert!(matches!(
            ResponsePlan::plan_network(true),
            ResponsePlan::Continue
        ));

        assert!(matches!(
            ResponsePlan::plan_network(false),
            ResponsePlan::DenyErrno {
                errno: libc::EACCES
            }
        ));
    }

    #[test]
    fn resource_verdict_maps_to_plan() {
        let target = resource_target();

        let allowed = ResourceCheckReply {
            ok: true,
            verdict: Verdict::allowed(VerdictSource::User),
            kind: target.kind,
            path: target.path.clone(),
            access: target.access,
            error: None,
        };

        assert!(matches!(
            resource_plan(resource_target(), Ok(allowed)),
            ResponsePlan::EmulateResource { .. }
        ));

        let denied = ResourceCheckReply {
            ok: true,
            verdict: Verdict::denied(VerdictSource::Policy {
                comment: Some("blocked".into()),
            }),
            kind: target.kind,
            path: target.path.clone(),
            access: target.access,
            error: Some("blocked".into()),
        };

        assert!(matches!(
            resource_plan(resource_target(), Ok(denied)),
            ResponsePlan::ResourcePolicyDenied { .. }
        ));

        assert!(matches!(
            resource_plan(
                target,
                Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
            ),
            ResponsePlan::ResourceRpcFailure { .. }
        ));
    }

    #[test]
    fn filesystem_verdict_maps_to_plan() {
        let target = filesystem_target();
        let check = &target.checks[0];

        let allowed = FilesystemCheckReply {
            ok: true,
            verdict: Verdict::allowed(VerdictSource::User),
            path: check.path.clone(),
            access: check.access,
            error: None,
        };

        assert!(matches!(
            filesystem_plan(&check.path, check.access, Ok(allowed)),
            FilesystemDecision::Allow
        ));

        let denied = FilesystemCheckReply {
            ok: true,
            verdict: Verdict::denied(VerdictSource::Policy {
                comment: Some("blocked".into()),
            }),
            path: check.path.clone(),
            access: check.access,
            error: Some("blocked".into()),
        };

        assert!(matches!(
            filesystem_plan(&check.path, check.access, Ok(denied)),
            FilesystemDecision::Plan(ResponsePlan::FilesystemPolicyDenied { .. })
        ));

        assert!(matches!(
            filesystem_plan(
                Path::new("/tmp/example"),
                FileAccess::Write,
                Err(io::Error::new(io::ErrorKind::TimedOut, "timeout")),
            ),
            FilesystemDecision::Plan(ResponsePlan::FilesystemRpcFailure { .. })
        ));
    }
}
