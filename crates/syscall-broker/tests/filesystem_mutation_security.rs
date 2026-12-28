//! A mutation that names a symlink is judged on the link itself, which is what
//! the syscall removes or replaces.

use std::ffi::CString;

use agent_sandbox_core::{FileAccess, policy::FilesystemCheck};
use agent_sandbox_syscall::policy::nr;
use agent_sandbox_syscall_broker::{
    FilesystemTarget, Resolver, SeccompData, SeccompNotif, SyscallTarget, target_from_notification,
};

/// The checks an `unlink(path)` by this process asks for.
fn unlink_checks(path: &str) -> Vec<FilesystemCheck> {
    let path = CString::new(path).expect("nul-free test path");
    let notif = SeccompNotif {
        pid: std::process::id(),
        data: SeccompData {
            nr: i32::try_from(nr::UNLINK).expect("syscall number fits in seccomp_data.nr"),
            args: [path.as_ptr() as u64, 0, 0, 0, 0, 0],
            ..SeccompData::default()
        },
        ..SeccompNotif::default()
    };
    let target = target_from_notification(&Resolver::default(), &notif).expect("classify unlink");

    let Some(SyscallTarget::Filesystem(FilesystemTarget { checks, .. })) = target else {
        panic!("expected filesystem mutation target");
    };

    checks.as_slice().to_vec()
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn relative_mutation_names_the_symlink_itself() {
    let cwd = std::env::current_dir().expect("current directory");
    let root = cwd.join(format!("broker-relative-{}", std::process::id()));
    std::fs::create_dir(&root).expect("temporary directory");
    let target = root.join("target");
    let alias = root.join("alias");
    std::fs::write(&target, b"target").expect("target file");
    std::os::unix::fs::symlink(&target, &alias).expect("alias");

    let relative = alias
        .strip_prefix(&cwd)
        .expect("relative alias")
        .to_string_lossy();

    let checks = unlink_checks(&relative);
    std::fs::remove_dir_all(&root).expect("remove temporary directory");
    assert_eq!(checks, vec![FilesystemCheck {
        path: alias,
        access: FileAccess::Write,
    }]);
}
