//! The write denies that keep one sandbox from giving a later one a policy:
//! it may not write a project policy directory anywhere, nor change which
//! file a trusted policy path names.

use std::{
    collections::BTreeSet,
    ffi::OsString,
    path::{Component, Path, PathBuf},
};

use agent_sandbox_core::{FileAccess, FilesystemRule};

/// Project policy directories in any directory, and everything below them.
const PROJECT_POLICY_GLOBS: [&str; 2] = ["/**/.agent-sandbox", "/**/.agent-sandbox/**"];

/// Symlinks followed on the way to one path, the kernel's own bound.
const MAX_LINKS: u32 = 40;

const COMMENT: &str = "trusted policy location";

/// Deny writes to every project policy directory, to the user policy
/// directory below `home`, and to each directory entry on the way to one of
/// `policy_files`. The entry rules cover the entry alone, so other files in
/// the same directories stay writable.
pub(super) fn write_denies(home: Option<&Path>, policy_files: &[PathBuf]) -> Vec<FilesystemRule> {
    let mut entries = BTreeSet::new();

    for file in policy_files {
        resolution_trail(file, &mut entries);
    }

    let trees = PROJECT_POLICY_GLOBS
        .iter()
        .map(PathBuf::from)
        .chain(home.map(|home| home.join(".config/agent-sandbox")))
        .map(|path| FilesystemRule::new(path, FileAccess::Write, COMMENT));
    let exact = entries.iter().filter_map(|entry| {
        let Some(entry) = entry.to_str() else {
            tracing::warn!(path = ?entry, "cannot protect a policy location that is not UTF-8");
            return None;
        };

        Some(FilesystemRule::exact_entry(
            entry,
            FileAccess::Write,
            COMMENT,
        ))
    });

    trees.chain(exact).collect()
}

/// Add every directory entry the kernel passes to reach `path`: each
/// ancestor, each symlink on the way and each entry of its target, all below
/// resolved parents. Missing entries are added as written.
fn resolution_trail(path: &Path, trail: &mut BTreeSet<PathBuf>) {
    let mut at = PathBuf::from("/");
    // The names still to walk, the next one last.
    let mut names = Vec::new();
    push_names(&mut names, path);
    let mut links = 0;

    while let Some(name) = names.pop() {
        if name == ".." {
            at.pop();
            continue;
        }

        at.push(name);
        trail.insert(at.clone());

        // Anything but a symlink, a missing entry included, has no target.
        let Ok(target) = std::fs::read_link(&at) else {
            continue;
        };

        links += 1;

        if links > MAX_LINKS {
            return;
        }

        if target.is_absolute() {
            at = PathBuf::from("/");
        } else {
            at.pop();
        }

        push_names(&mut names, &target);
    }
}

fn push_names(names: &mut Vec<OsString>, path: &Path) {
    names.extend(
        path.components()
            .rev()
            .filter_map(|component| match component {
                Component::Normal(name) => Some(name.to_owned()),
                Component::ParentDir => Some("..".into()),
                _ => None,
            }),
    );
}
