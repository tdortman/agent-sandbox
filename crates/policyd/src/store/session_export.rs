//! Per-session filesystem export for the syscall broker.
//!
//! The broker runs as the sandbox user and cannot ask policyd for the merged
//! policy, so policyd keeps one root-owned file per exported session in the
//! directory it shares with sandboxes, holding the filesystem rules merged
//! for that session's user, project and package, with the Session runtime
//! decisions of the approval UIs bound to the session added to its allow and
//! deny rules. A session is exported only once policyd has started its
//! filesystem monitor: without one nothing checks reads, and the agent could
//! read the merged rules, which are secret from it. The file is rewritten
//! only when its bytes change and removed with the session. The merged policy
//! denies the whole export directory, and
//! [`PolicyStore::session_export_verdict`] lets only the session's own broker
//! read its own file.

use std::{
    borrow::Cow,
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
    time::SystemTime,
};

use agent_sandbox_core::{
    FileAccess, ProcessIds, REFRESH_INTERVAL, ResolvedRequestContext, Verdict, VerdictSource,
    is_descendant_of, session_export_path,
};

use super::{
    PolicyStore,
    access::custody_unavailable,
    context::{ClaimedPaths, read_proc_ppid},
    create_dir_all_mode,
    types::ExportReader,
    write_atomic_file,
};

const DIRECTORY_MODE: u32 = 0o755;
const FILE_MODE: u32 = 0o644;

/// Reap ended sandboxes and rewrite every monitored session's export each
/// [`REFRESH_INTERVAL`], so edits to policy files reach the broker and the
/// decision generation's subscribers without a policyd request.
pub async fn run_session_export_ticker(store: Arc<PolicyStore>) {
    let mut ticker = tokio::time::interval(REFRESH_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        store.reap_ended_sessions().await;
        PolicyStore::blocking(|| {
            store.export_session_filesystems();
            store.observe_policy_files();
        });
    }
}

impl PolicyStore {
    fn shared_dir(&self) -> Option<&Path> {
        self.args.sandbox_socket.parent()
    }

    /// Directory holding every session's export, or `None` when the sandbox
    /// socket has no directory to share it from.
    pub(crate) fn session_export_dir(&self) -> Option<&Path> {
        self.session_export_dir.as_deref()
    }

    /// Bring every monitored session's export up to date and remove the
    /// exports of sessions that are gone or have no monitor.
    pub(crate) fn export_session_filesystems(&self) {
        let Some(root) = self.session_export_dir() else {
            return;
        };

        let sessions = self.sandbox_sessions.snapshot();

        for (session_id, registration) in sessions.iter() {
            if registration.export_reader.is_some() {
                self.export_session_filesystem(session_id);
            }
        }

        let Ok(entries) = std::fs::read_dir(root) else {
            return;
        };

        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && sessions
                    .get(name)
                    .is_none_or(|registration| registration.export_reader.is_none())
            {
                self.remove_session_filesystem_export(name);
            }
        }
    }

    /// Write `session_id`'s export when its merged rules changed. Failures
    /// are logged: the broker then keeps answering from its previous copy
    /// until the next tick or, once the file is gone, asks policyd. A session
    /// without a filesystem monitor is not written.
    pub(crate) fn export_session_filesystem(&self, session_id: &str) {
        let Some(path) = self
            .shared_dir()
            .and_then(|dir| session_export_path(dir, session_id))
        else {
            return;
        };
        let Some(ctx) = self.exported_session_context(session_id) else {
            return;
        };

        let merged = self.merged_for(&ctx);
        let mut filesystem = Cow::Borrowed(&merged.filesystem);

        if merged.custody_failed {
            filesystem = Cow::Owned(custody_unavailable());
        } else if let Ok(inner) = self.inner.try_lock() {
            // Contended state is read as holding no session decisions: a
            // grant is never kept past its revocation, and the next tick
            // retries.
            self.append_session_filesystem(&mut filesystem, &inner, &ctx);
        }

        let result = EXPORT_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .write_if_changed(&path, &filesystem);

        if let Err(error) = result {
            tracing::warn!(session_id, %error, "cannot write session filesystem export");
        }
    }

    /// Remove `session_id`'s export. Call when its registration goes away.
    pub(crate) fn remove_session_filesystem_export(&self, session_id: &str) {
        let Some(path) = self
            .shared_dir()
            .and_then(|dir| session_export_path(dir, session_id))
        else {
            return;
        };
        EXPORT_CACHE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .written
            .remove(&path);
        let Some(dir) = path.parent() else {
            return;
        };

        if let Err(error) = std::fs::remove_dir_all(dir)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(session_id, %error, "cannot remove session filesystem export");
        }
    }

    /// Record the reader of `session_id`'s export after its filesystem
    /// monitor started, and export its rules without waiting for a tick.
    ///
    /// `peer_pid` is the process that armed the monitor. Its parent is the
    /// syscall broker when that gate is on and bwrap otherwise, either way a
    /// process the agent cannot replace. The parent is recorded only when it
    /// descends from the session's registered launcher.
    pub(crate) fn record_export_reader(&self, session_id: &str, peer_pid: u32) {
        let launcher_pid = self
            .sandbox_sessions
            .snapshot()
            .get(session_id)
            .and_then(|registration| registration.launcher_pid());
        let reader = read_proc_ppid(peer_pid)
            .filter(|parent| launcher_pid.is_some_and(|pid| is_descendant_of(pid, *parent)))
            .and_then(ExportReader::of);

        if reader.is_none() {
            tracing::warn!(
                session_id,
                peer_pid,
                "filesystem monitor armed by a process outside the launcher; export disabled"
            );
            return;
        }

        self.set_export_reader(session_id, reader);
    }

    /// Set the export reader of `session_id` and write its export when there
    /// is one.
    pub(super) fn set_export_reader(&self, session_id: &str, reader: Option<ExportReader>) {
        self.update_registry(|sessions| {
            if let Some(registration) = sessions.get_mut(session_id) {
                registration.export_reader = reader;
            }
        });
        Self::blocking(|| self.export_session_filesystem(session_id));
    }

    /// The request context the session's own sandbox requests resolve to,
    /// or `None` when the session is unknown or has no export reader.
    fn exported_session_context(&self, session_id: &str) -> Option<ResolvedRequestContext> {
        let sessions = self.sandbox_sessions.snapshot();
        let registration = sessions
            .get(session_id)
            .filter(|registration| registration.export_reader.is_some())?;
        let project_root =
            Some(registration.project_root.as_path()).filter(|root| !root.as_os_str().is_empty());

        Some(self.resolve_trusted_context(
            ClaimedPaths {
                project_root,
                ..ClaimedPaths::default()
            },
            ProcessIds::from_options(None, Some(registration.owner_uid)),
            Some(session_id),
        ))
    }

    /// The verdict for a path inside the export directory, or `None` for any
    /// other path.
    ///
    /// Only a read of the requesting session's own file is allowed, and only
    /// by the process recorded as the session's export reader. The opener's
    /// pid may be a thread id, so it is matched by thread group. The reader
    /// is the parent of the monitor's armer, which the agent cannot replace.
    pub(super) fn session_export_verdict(
        &self,
        path: &Path,
        access: FileAccess,
        ctx: &ResolvedRequestContext,
    ) -> Option<Verdict> {
        path.strip_prefix(self.session_export_dir()?).ok()?;

        let own_file = ctx
            .sandbox_session_id
            .as_deref()
            .zip(self.shared_dir())
            .and_then(|(id, dir)| session_export_path(dir, id));
        let readable = access == FileAccess::Read
            && own_file.as_deref() == Some(path)
            && self.is_export_reader(ctx);

        Some(if readable {
            Verdict::allowed(VerdictSource::Infrastructure)
        } else {
            Verdict::denied(VerdictSource::policy())
        })
    }

    fn is_export_reader(&self, ctx: &ResolvedRequestContext) -> bool {
        let (Some(id), Some(pid)) = (ctx.sandbox_session_id.as_deref(), ctx.ids.pid()) else {
            return false;
        };
        let reader = self
            .sandbox_sessions
            .snapshot()
            .get(id)
            .and_then(|registration| registration.export_reader);

        reader.is_some_and(|reader| reader.is_thread_of_reader(pid))
    }
}

struct WrittenExport {
    dev: u64,
    ino: u64,
    len: u64,
    modified: Option<SystemTime>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct ExportCache {
    scratch: Vec<u8>,
    written: HashMap<PathBuf, WrittenExport>,
}

static EXPORT_CACHE: LazyLock<Mutex<ExportCache>> = LazyLock::new(Mutex::default);

impl ExportCache {
    /// Atomically replace `path` with serialized `filesystem` unless the file
    /// matches what was last written or read from disk.
    fn write_if_changed(
        &mut self,
        path: &Path,
        filesystem: &agent_sandbox_core::FilesystemSection,
    ) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        self.scratch.clear();
        serde_json::to_writer_pretty(&mut self.scratch, filesystem)
            .map_err(std::io::Error::other)?;

        if let Ok(meta) = std::fs::metadata(path)
            && let Some(prev) = self.written.get(path)
            && prev.dev == meta.dev()
            && prev.ino == meta.ino()
            && prev.len == meta.len()
            && prev.modified == meta.modified().ok()
            && prev.bytes == self.scratch
        {
            return Ok(());
        }

        if std::fs::read(path).is_ok_and(|current| current == self.scratch) {
            if let Ok(meta) = std::fs::metadata(path) {
                self.written.insert(path.to_path_buf(), WrittenExport {
                    dev: meta.dev(),
                    ino: meta.ino(),
                    len: meta.len(),
                    modified: meta.modified().ok(),
                    bytes: self.scratch.clone(),
                });
            }
            return Ok(());
        }

        let dir = path
            .parent()
            .ok_or_else(|| std::io::Error::other("export path has no directory"))?;
        create_dir_all_mode(dir, DIRECTORY_MODE)?;
        write_atomic_file(
            path,
            &self.scratch,
            FILE_MODE,
            &path.with_extension("tmp"),
            true,
        )?;
        if let Ok(meta) = std::fs::metadata(path) {
            self.written.insert(path.to_path_buf(), WrittenExport {
                dev: meta.dev(),
                ino: meta.ino(),
                len: meta.len(),
                modified: meta.modified().ok(),
                bytes: self.scratch.clone(),
            });
        }
        Ok(())
    }
}
