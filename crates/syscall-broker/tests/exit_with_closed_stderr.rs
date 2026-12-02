//! The broker's stderr is the sandboxed program's, so it can be a pipe
//! nobody reads any more. The broker must still end with its child's status.

use std::{
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn broker_ends_with_its_child_status_when_stderr_is_a_closed_pipe() {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);

    // The shell forks the child and then becomes the broker, as the arming
    // binary does. Stdin stands in for the listener: receiving on it fails,
    // so the workers log warnings to the closed pipe the whole time.
    let mut broker = Command::new("sh")
        .arg("-c")
        .arg(r#"sh -c 'sleep 0.3; exit 7' & exec "$0" --listener-fd 0 --child-pid $! --network-mode proxy --policy-socket /nonexistent"#)
        .arg(env!("CARGO_BIN_EXE_agent-sandbox-syscall-broker"))
        .env("RUST_LOG", "agent_sandbox_syscall_broker=debug")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(writer)
        .spawn()
        .expect("spawn broker");

    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = broker.try_wait().expect("wait for broker") {
            break status;
        }

        if Instant::now() >= deadline {
            broker.kill().expect("kill hung broker");
            panic!("the broker outlived its child");
        }

        std::thread::sleep(Duration::from_millis(20));
    };

    assert_eq!(status.code(), Some(7));
}
