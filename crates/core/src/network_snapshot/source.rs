//! Held policy paths for the epoch observer. No path canonicalization: both
//! sides of every symlink and each directory entry must remain observable.
use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    fs::{File, OpenOptions},
    io,
    os::unix::{
        ffi::{OsStrExt, OsStringExt},
        fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};

use nix::{
    fcntl::{OFlag, OpenHow, ResolveFlag, openat, openat2, readlinkat},
    sys::{stat::Mode, statfs::fstatfs},
};

pub(super) struct Entry {
    pub directory: PathBuf,
    pub name: OsString,
    pub file: File,
}

struct Link {
    path: PathBuf,
    target: OsString,
    file: File,
}

pub(super) struct SourcePath {
    pub original: PathBuf,
    pub resolved: PathBuf,
    pub entries: Vec<Entry>,
    links: Vec<Link>,
}

impl SourcePath {
    pub fn open(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "policy path must be absolute without parent traversal",
            ));
        }
        let mut pending: VecDeque<_> = path
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .skip(1)
            .map(|s| OsString::from_vec(s.to_vec()))
            .collect();
        let mut directory = PathBuf::from("/");
        let mut entries = Vec::new();
        let mut links = Vec::new();
        while let Some(name) = pending.pop_front() {
            if name.is_empty() {
                continue;
            }
            if entries.len() == 64 || name.as_bytes().len() > 255 {
                return Err(io::Error::other("policy path exceeds observer capacity"));
            }
            let file = open_directory(&directory)?;
            entries.push(Entry {
                directory: directory.clone(),
                name: name.clone(),
                file,
            });
            let entry = entries
                .last()
                .ok_or_else(|| io::Error::other("missing path entry"))?;
            if name == "." {
                continue;
            }
            if name == ".." {
                directory.pop();
                continue;
            }
            let child = directory.join(&name);
            let fd = match openat(
                &entry.file,
                name.as_os_str(),
                OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(nix::errno::Errno::ENOENT) if pending.is_empty() => {
                    directory = child;
                    break;
                }
                Err(error) => return Err(error.into()),
            };
            let file = File::from(fd);
            if !file.metadata()?.file_type().is_symlink() {
                directory = child;
                continue;
            }
            if links.len() == 40 {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            // Ordinary local symlinks have immutable targets. Procfs magic
            // links and filesystems without that contract cannot grant access.
            if !matches!(
                fstatfs(&file)?.filesystem_type().0,
                0x9123_683E | 0xEF53 | 0x0102_1994 | 0x5846_5342 | 0x7371_7368 | 0xE0F5_E1E2
            ) {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
            let target = readlinkat(&file, "")?;
            if target.as_bytes().starts_with(b"/") {
                directory = PathBuf::from("/");
            }
            for component in target.as_bytes().split(|b| *b == b'/').rev() {
                pending.push_front(OsString::from_vec(component.to_vec()));
            }
            links.push(Link {
                path: child,
                target,
                file,
            });
        }
        Ok(Self {
            original: path.to_owned(),
            resolved: directory,
            entries,
            links,
        })
    }

    pub fn verify_root(&self, root: &File) -> io::Result<()> {
        let compare = |path: &Path, expected: &File| -> io::Result<()> {
            let actual = open_in_root(root, path)?;
            let actual = actual.metadata()?;
            let expected = expected.metadata()?;
            if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
                return Err(io::Error::other("resolver source path differs"));
            }
            Ok(())
        };
        // Matching leaves alone misses independently replaceable aliases.
        for entry in &self.entries {
            compare(&entry.directory, &entry.file)?;
        }
        for link in &self.links {
            compare(&link.path, &link.file)?;
        }
        let expected = self.open_watch(true)?;
        match expected {
            Some(file) => compare(&self.resolved, &file),
            None => match open_in_root(root, &self.resolved) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
                Ok(_) => Err(io::Error::other("resolver has an unobserved source")),
            },
        }
    }

    pub fn links(&self) -> impl Iterator<Item = &File> {
        self.links.iter().map(|link| &link.file)
    }

    pub fn recheck_links(&self) -> io::Result<()> {
        for link in &self.links {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&link.path)?;
            let before = link.file.metadata()?;
            let after = file.metadata()?;
            let target = readlinkat(&file, "")?;
            if !after.file_type().is_symlink()
                || before.dev() != after.dev()
                || before.ino() != after.ino()
                || target != link.target
            {
                return Err(io::Error::other(
                    "policy symlink changed during observation",
                ));
            }
        }
        Ok(())
    }

    pub fn open_source(&self, recheck: bool) -> io::Result<Option<File>> {
        self.open_entry(recheck, false)
    }

    pub fn open_watch(&self, recheck: bool) -> io::Result<Option<File>> {
        self.open_entry(recheck, true)
    }

    fn open_entry(&self, recheck: bool, watch_only: bool) -> io::Result<Option<File>> {
        let path = if recheck {
            &self.original
        } else {
            &self.resolved
        };
        let nofollow = if recheck && !self.links.is_empty() {
            0
        } else {
            libc::O_NOFOLLOW
        };
        let access = if watch_only { libc::O_PATH } else { 0 };
        match OpenOptions::new()
            .read(true)
            .custom_flags(access | nofollow | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => {
                let kind = file.metadata()?.file_type();
                if kind.is_file() || (watch_only && !kind.is_symlink()) {
                    Ok(Some(file))
                } else {
                    Err(io::Error::other("unexpected policy source type"))
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn open_in_root(root: &File, path: &Path) -> io::Result<File> {
    Ok(File::from(openat2(
        root,
        path,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_IN_ROOT | ResolveFlag::RESOLVE_NO_MAGICLINKS),
    )?))
}

pub(super) fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

pub(super) fn entry_name(name: &OsStr) -> io::Result<[u8; 256]> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 || bytes.contains(&0) || bytes.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid watched entry name",
        ));
    }
    let mut value = [0; 256];
    value[..bytes.len()].copy_from_slice(bytes);
    Ok(value)
}
