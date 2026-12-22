//! Zero-allocation-lookup exact-path decision cache, broker-pushed safe
//! read-only prefix list, and protected `$HOME` persistence path guard.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use crate::protocol::PathAccessKind;

const MAX_CACHE_ENTRIES: usize = 2048;

impl PathAccessKind {
    const fn bit_shift(self) -> u32 {
        match self {
            Self::FileRead => 0,
            Self::FileWrite => 2,
            Self::FileReadWrite => 4,
            Self::FileExecute => 6,
            Self::DeviceRead => 8,
            Self::DeviceWrite => 10,
            Self::DeviceReadWrite => 12,
        }
    }
}

/// In-memory policy decision cache invalidated immediately on broker `'I'`.
///
/// Maps each canonical path to a compact 16-bit packed verdict table (2 bits
/// per [`PathAccessKind`]: `00` = uncached, `01` = denied, `10` = allowed) so
/// lookups borrow `&Path` directly with zero heap allocations.
#[derive(Default)]
pub struct DecisionCache {
    exact: HashMap<PathBuf, u16>,
    safe_read_prefixes: Vec<PathBuf>,
}

impl DecisionCache {
    /// Look up a cached decision for `(kind, target)` without allocating.
    #[must_use]
    pub fn lookup(&self, kind: PathAccessKind, target: &Path) -> Option<bool> {
        if kind == PathAccessKind::FileRead
            && self
                .safe_read_prefixes
                .iter()
                .any(|prefix| target.starts_with(prefix))
        {
            return Some(true);
        }
        let bits = self.exact.get(target)?;
        match (bits >> kind.bit_shift()) & 0b11 {
            0b10 => Some(true),
            0b01 => Some(false),
            _ => None,
        }
    }

    /// Insert a cacheable decision returned by the broker (`'C'` or `'N'`).
    pub fn insert(&mut self, kind: PathAccessKind, target: &Path, allowed: bool) {
        let shift = kind.bit_shift();
        let val: u16 = if allowed { 0b10 } else { 0b01 } << shift;
        if let Some(entry) = self.exact.get_mut(target) {
            *entry = (*entry & !(0b11_u16 << shift)) | val;
            return;
        }
        if self.exact.len() >= MAX_CACHE_ENTRIES {
            self.exact.clear();
        }
        self.exact.insert(target.to_path_buf(), val);
    }

    /// Clear all cached exact-path decisions (on broker `'I'` invalidation).
    pub fn clear(&mut self) {
        self.exact.clear();
    }

    /// Replace the broker-pushed safe read-only prefix list (`'K'` frame).
    pub fn set_safe_prefixes(&mut self, prefixes: Vec<PathBuf>) {
        self.safe_read_prefixes = prefixes;
    }
}

/// Whether policy may never grant `kind` on `target`, whatever broad home
/// rules say. Credential stores and most login persistence files under `$HOME`
/// are sealed entirely; tools and configuration that commands must read stay
/// readable but can never be written or replaced.
#[must_use]
pub fn is_protected_home_path(home: &Path, target: &Path, kind: PathAccessKind) -> bool {
    const SEALED: &str = "\
.agent-sandbox-remote .ssh .local/bin .nix-profile .config/environment.d .config/systemd \
                          .pam_environment .profile .bashrc .bash_profile .bash_login \
                          .bash_logout .zshenv .zshrc .zprofile .zlogin .cshrc .tcshrc .login \
                          .kshrc .config/fish .gnupg .netrc .git-credentials .aws .kube .docker";
    const READ_ONLY: &str = "bin .cargo/bin .gitconfig";
    target.strip_prefix(home).is_ok_and(|rel| {
        let listed = |entries: &str| {
            entries
                .split(' ')
                .any(|entry| rel.starts_with(Path::new(entry)))
        };
        let reading = matches!(kind, PathAccessKind::FileRead | PathAccessKind::FileExecute);
        listed(SEALED) || (!reading && listed(READ_ONLY))
    })
}
