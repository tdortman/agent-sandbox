/// Implements string serde for `$ty`. `ser` maps `&$ty` to an `AsRef<str>`;
/// `collect` maps it to a `Display` value written without an intermediate
/// `String`.
macro_rules! impl_str_serde {
    ($ty:ty, ser = $ser:expr, de = $de:expr) => {
        impl serde::Serialize for $ty {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                serializer.serialize_str(AsRef::<str>::as_ref(&($ser)(self)))
            }
        }

        impl_str_serde!(@deserialize $ty, $de);
    };
    ($ty:ty, collect = $collect:expr, de = $de:expr) => {
        impl serde::Serialize for $ty {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                serializer.collect_str(&($collect)(self))
            }
        }

        impl_str_serde!(@deserialize $ty, $de);
    };
    (@deserialize $ty:ty, $de:expr) => {
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                $crate::internal::parse_str(deserializer, $de)
            }
        }
    };
}

use std::{
    borrow::Borrow,
    collections::HashMap,
    fmt, fs,
    hash::Hash,
    io,
    os::{fd::AsFd, unix::fs::MetadataExt},
    path::Path,
    sync::Mutex,
};

use aya::{
    maps::{MapData, MapType},
    programs::ProgramInfo,
};

macro_rules! impl_as_str_display {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl std::fmt::Display for $ty {
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str(self.as_str())
                }
            }
        )+
    };
}

macro_rules! impl_getters {
    (
        $(
            $(#[$meta:meta])*
            $name:ident($($self:tt)+) -> $ret:ty { $body:expr }
        )*
    ) => {
        $(
            $(#[$meta])*
            #[must_use]
            pub const fn $name($($self)+) -> $ret {
                $body
            }
        )*
    };
}

/// Deserialize a string and hand it to `parse` without taking ownership of it.
pub fn parse_str<'de, D, T, E>(
    deserializer: D,
    parse: impl FnOnce(&str) -> Result<T, E>,
) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    E: fmt::Display,
{
    // The parse error is raised after the string is consumed, so the format
    // reports it at the position of the enclosing value.
    deserializer
        .deserialize_str(ParseStr(parse))?
        .map_err(serde::de::Error::custom)
}

struct ParseStr<F>(F);

impl<T, E, F: FnOnce(&str) -> Result<T, E>> serde::de::Visitor<'_> for ParseStr<F> {
    type Value = Result<T, E>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a string")
    }

    fn visit_str<X: serde::de::Error>(self, value: &str) -> Result<Self::Value, X> {
        Ok((self.0)(value))
    }
}

/// The value cached under `key`, building and caching it on a miss. An owned
/// key is made only to insert.
pub fn try_cached_or_insert<K, Q, V, E>(
    map: &Mutex<HashMap<K, V>>,
    cap: usize,
    key: &Q,
    build: impl FnOnce() -> Result<V, E>,
) -> Result<V, E>
where
    K: Borrow<Q> + Eq + Hash,
    Q: Eq + Hash + ToOwned<Owned = K> + ?Sized,
    V: Clone,
{
    if let Ok(cache) = map.lock()
        && let Some(value) = cache.get(key)
    {
        return Ok(value.clone());
    }
    let value = build()?;
    if let Ok(mut cache) = map.lock() {
        if cache.len() >= cap {
            cache.clear();
        }
        cache.insert(key.to_owned(), value.clone());
    }
    Ok(value)
}

pub fn invalid_data(message: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn extend_unique<T: Clone + PartialEq>(dst: &mut Vec<T>, src: &[T]) {
    for item in src {
        if !dst.contains(item) {
            dst.push(item.clone());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileVersion {
    device: u64,
    inode: u64,
    size: u64,
    modified: i64,
    modified_nanos: i64,
    changed: i64,
    changed_nanos: i64,
}

impl FileVersion {
    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            modified: meta.mtime(),
            modified_nanos: meta.mtime_nsec(),
            changed: meta.ctime(),
            changed_nanos: meta.ctime_nsec(),
        }
    }

    pub fn of(path: &Path) -> io::Result<Option<Self>> {
        match fs::metadata(path) {
            Ok(meta) => Ok(Some(Self::from_metadata(&meta))),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

pub fn with_proc_status_field<R>(
    path: &Path,
    prefix: &str,
    on_value: impl FnOnce(&str) -> R,
) -> Option<R> {
    use std::io::{BufRead, BufReader};

    let status_path = if let Some(buf) =
        agent_sandbox_sysutil::StackBuf::<64>::try_fmt(format_args!("{}/status", path.display()))
    {
        return with_status_file(buf.as_path(), prefix, on_value);
    } else {
        path.join("status")
    };
    return with_status_file(&status_path, prefix, on_value);

    fn with_status_file<R>(
        status_path: &Path,
        prefix: &str,
        on_value: impl FnOnce(&str) -> R,
    ) -> Option<R> {
        let mut raw = [0_u8; 2048];
        if let Some(len) =
            agent_sandbox_sysutil::read_small_file_into(status_path, &mut raw).ok()?
        {
            let status = std::str::from_utf8(&raw[..len]).ok()?;
            return status
                .lines()
                .find_map(|line| line.strip_prefix(prefix))
                .map(|rest| on_value(rest.trim()));
        }

        let mut reader = BufReader::new(fs::File::open(status_path).ok()?);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).ok()? == 0 {
                return None;
            }
            if let Some(rest) = line.trim_end_matches(['\r', '\n']).strip_prefix(prefix) {
                return Some(on_value(rest.trim()));
            }
        }
    }
}

pub fn peer_pidfd_exited(fd: impl AsFd) -> io::Result<bool> {
    use nix::poll::{PollFd, PollFlags, PollTimeout, poll};

    let mut descriptors = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
    Ok(poll(&mut descriptors, PollTimeout::ZERO)? != 0)
}

pub fn clk_tck() -> io::Result<u64> {
    nix::unistd::sysconf(nix::unistd::SysconfVar::CLK_TCK)?
        .and_then(|ticks| u64::try_from(ticks).ok())
        .filter(|ticks| *ticks > 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing clock tick frequency"))
}

pub fn ns_to_clock_ticks(ns: u64, clock_ticks: u64) -> io::Result<u64> {
    u64::try_from(u128::from(ns) * u128::from(clock_ticks) / 1_000_000_000)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "process start time overflow"))
}

macro_rules! read_int_fn {
    ($name:ident, $ty:ty, $conv:ident) => {
        pub fn $name(bytes: &[u8], offset: usize) -> Option<$ty> {
            bytes
                .get(offset..offset + std::mem::size_of::<$ty>())?
                .try_into()
                .ok()
                .map(<$ty>::$conv)
        }
    };
}

read_int_fn!(read_u16_be, u16, from_be_bytes);
read_int_fn!(read_u16_ne, u16, from_ne_bytes);
read_int_fn!(read_u32_ne, u32, from_ne_bytes);
read_int_fn!(read_i32_ne, i32, from_ne_bytes);
read_int_fn!(read_u64_ne, u64, from_ne_bytes);

pub fn check_map_layout(
    data: &MapData,
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: Option<u32>,
    message: &str,
) -> io::Result<()> {
    let info = data.info().map_err(io::Error::other)?;
    if info.map_type().map_err(io::Error::other)? != map_type
        || info.key_size() != key_size
        || info.value_size() != value_size
        || max_entries.is_some_and(|max| info.max_entries() != max)
    {
        return Err(io::Error::other(message));
    }
    Ok(())
}

pub fn for_each_program_map(
    info: &ProgramInfo,
    mut f: impl FnMut(u32, MapData, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    for id in info
        .map_ids()
        .map_err(io::Error::other)?
        .unwrap_or_default()
    {
        let data = MapData::from_id(id).map_err(io::Error::other)?;
        let map = data.info().map_err(io::Error::other)?;
        f(id, data, map.name())?;
    }
    Ok(())
}

pub fn find_program_map(
    info: &ProgramInfo,
    name: &[u8],
    map_type: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    layout_err: &str,
    missing_err: &str,
) -> io::Result<MapData> {
    let mut found = None;
    for_each_program_map(info, |_, data, map_name| {
        if map_name != name {
            return Ok(());
        }
        if found.is_some() {
            return Err(io::Error::other(layout_err));
        }
        check_map_layout(
            &data,
            map_type,
            key_size,
            value_size,
            Some(max_entries),
            layout_err,
        )?;
        found = Some(data);
        Ok(())
    })?;
    found.ok_or_else(|| io::Error::other(missing_err))
}
