//! Fixed-size stack byte buffers and bounded file reads for allocation-free
//! formatting and procfs/path handling.

use std::{
    ffi::{CStr, OsStr},
    fmt,
    fs::File,
    io::{self, Read},
    os::unix::ffi::OsStrExt,
    path::Path,
};

/// A fixed-capacity byte buffer backed by a stack array.
#[derive(Clone, Copy)]
pub struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for StackBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> StackBuf<N> {
    /// Create an empty buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// Format `args` into a fresh buffer, returning `None` if it does not fit.
    #[must_use]
    pub fn try_fmt(args: fmt::Arguments<'_>) -> Option<Self> {
        let mut out = Self::new();
        fmt::write(&mut out, args).ok().map(|()| out)
    }

    /// Reset the buffer length to zero without clearing existing bytes.
    pub const fn clear(&mut self) {
        self.len = 0;
    }

    /// Number of initialized bytes currently stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether the buffer contains no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append a single byte if capacity remains.
    pub const fn push_byte(&mut self, byte: u8) -> bool {
        if self.len >= N {
            return false;
        }
        self.buf[self.len] = byte;
        self.len += 1;
        true
    }

    /// Append `bytes` if capacity remains.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return false;
        };
        if end > N {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        true
    }

    /// Append UTF-8 string bytes if capacity remains.
    pub fn push_str(&mut self, s: &str) -> bool {
        self.push_bytes(s.as_bytes())
    }

    /// View the initialized bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// View the initialized bytes as UTF-8.
    ///
    /// # Errors
    /// Returns [`std::str::Utf8Error`] if the buffered bytes are not valid
    /// UTF-8.
    pub fn as_str(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(self.as_bytes())
    }

    /// View the initialized bytes as a Unix [`Path`].
    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(OsStr::from_bytes(self.as_bytes()))
    }

    /// Expose the buffered bytes as a NUL-terminated [`CStr`] without changing
    /// [`Self::len`], returning `None` if no byte remains for the terminator
    /// or the buffer contains an interior NUL.
    pub fn to_cstr(&mut self) -> Option<&CStr> {
        if self.len >= N {
            return None;
        }
        self.buf[self.len] = 0;
        CStr::from_bytes_with_nul(&self.buf[..=self.len]).ok()
    }
}

impl<const N: usize> fmt::Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.push_str(s) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

impl<const N: usize> io::Write for StackBuf<N> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.push_bytes(buf) {
            Ok(buf.len())
        } else {
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "stack buffer overflow",
            ))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Read an entire file into `buf` without heap allocation.
///
/// Returns `Ok(Some(len))` when the entire file fit inside `buf`, or
/// `Ok(None)` when the file is larger than `buf` so the caller can fall back
/// to a heap read.
///
/// # Errors
/// Returns any I/O error from opening or reading `path`.
pub fn read_small_file_into(path: &Path, buf: &mut [u8]) -> io::Result<Option<usize>> {
    let mut file = File::open(path)?;
    let mut len = 0;

    loop {
        if len == buf.len() {
            let mut extra = [0_u8; 1];
            return match file.read(&mut extra) {
                Ok(0) => Ok(Some(len)),
                Ok(_) => Ok(None),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => Err(error),
            };
        }

        match file.read(&mut buf[len..]) {
            Ok(0) => return Ok(Some(len)),
            Ok(n) => len += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Byte buffer stored inline on the stack up to `N` bytes, spilling to a
/// [`Vec<u8>`] only when larger.
#[allow(
    clippy::large_enum_variant,
    reason = "inline buffer avoids heap allocation for typical paths and names"
)]
#[derive(Clone)]
pub enum InlineBuf<const N: usize> {
    /// Bytes stored inline.
    Inline {
        /// Number of valid bytes in `bytes`.
        len: u16,
        /// Inline storage.
        bytes: [u8; N],
    },
    /// Overflow bytes stored on the heap.
    Heap(Vec<u8>),
}

impl<const N: usize> InlineBuf<N> {
    /// Construct an empty inline buffer.
    #[must_use]
    pub const fn new() -> Self {
        Self::Inline {
            len: 0,
            bytes: [0_u8; N],
        }
    }

    /// Copy `src` inline if it fits in `N` bytes (and `u16::MAX`), otherwise
    /// allocate a `Vec<u8>`.
    #[must_use]
    pub fn from_slice(src: &[u8]) -> Self {
        if src.len() <= N
            && let Ok(len) = u16::try_from(src.len())
        {
            let mut bytes = [0_u8; N];
            bytes[..src.len()].copy_from_slice(src);
            Self::Inline { len, bytes }
        } else {
            Self::Heap(src.to_vec())
        }
    }

    /// Construct from an existing `Vec<u8>`, moving inline if it fits.
    #[must_use]
    pub fn from_vec(vec: Vec<u8>) -> Self {
        if vec.len() <= N {
            Self::from_slice(&vec)
        } else {
            Self::Heap(vec)
        }
    }

    /// Borrow the stored bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Self::Heap(vec) => vec.as_slice(),
        }
    }

    /// Number of stored bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => usize::from(*len),
            Self::Heap(vec) => vec.len(),
        }
    }

    /// Whether no bytes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Convert into an owned `Vec<u8>`.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { len, bytes } => bytes[..usize::from(len)].to_vec(),
            Self::Heap(vec) => vec,
        }
    }
}

impl<const N: usize> fmt::Debug for InlineBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(OsStr::from_bytes(self.as_slice()), f)
    }
}

impl<const N: usize> Default for InlineBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> std::ops::Deref for InlineBuf<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl<const N: usize> PartialEq for InlineBuf<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl<const N: usize> Eq for InlineBuf<N> {}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::*;

    #[test]
    fn stack_buf_bounds_and_cstr_and_small_file() {
        let mut buf = StackBuf::<4>::new();
        assert!(buf.push_bytes(b"ab"));
        assert_eq!(buf.as_bytes(), b"ab");
        assert_eq!(buf.as_path(), Path::new("ab"));
        assert!(buf.push_byte(b'c'));
        assert!(!buf.push_bytes(b"de"));
        assert_eq!(buf.to_cstr().unwrap().to_bytes(), b"abc");

        // Exact capacity leaves no room for the trailing NUL.
        assert!(buf.push_byte(b'd'));
        assert!(!buf.push_byte(b'e'));
        assert!(buf.to_cstr().is_none());

        // Interior NUL is rejected by to_cstr.
        let mut nul = StackBuf::<8>::new();
        assert!(nul.push_bytes(b"a\0b"));
        assert!(nul.to_cstr().is_none());

        let dir = std::env::temp_dir().join(format!("stack-buf-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sample");
        std::fs::write(&file, b"1234").unwrap();
        let mut exact = [0_u8; 4];
        assert_eq!(read_small_file_into(&file, &mut exact).unwrap(), Some(4));
        assert_eq!(&exact, b"1234");
        let mut too_small = [0_u8; 3];
        assert_eq!(read_small_file_into(&file, &mut too_small).unwrap(), None);
        let mut larger = [0_u8; 8];
        assert_eq!(read_small_file_into(&file, &mut larger).unwrap(), Some(4));
        assert_eq!(&larger[..4], b"1234");
        std::fs::File::create(&file)
            .unwrap()
            .write_all(b"")
            .unwrap();
        assert_eq!(read_small_file_into(&file, &mut exact).unwrap(), Some(0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inline_buf_and_readlink_into_exact_and_truncation() {
        let ib = InlineBuf::<4>::new();
        assert!(ib.is_empty());
        assert_eq!(ib.len(), 0);
        assert_eq!(&*ib, b"");

        let fit = InlineBuf::<4>::from_slice(b"abcd");
        assert_eq!(fit.len(), 4);
        assert_eq!(fit.as_slice(), b"abcd");
        assert_eq!(format!("{fit:?}"), "\"abcd\"");
        assert!(matches!(fit, InlineBuf::Inline { .. }));
        assert_eq!(fit.into_vec(), b"abcd".to_vec());

        let spilled = InlineBuf::<4>::from_slice(b"abcde");
        assert_eq!(spilled.len(), 5);
        assert_eq!(format!("{spilled:?}"), "\"abcde\"");
        assert!(matches!(spilled, InlineBuf::Heap(_)));
        assert_eq!(spilled, InlineBuf::<4>::from_vec(b"abcde".to_vec()));

        let dir = std::env::temp_dir().join(format!("readlink-into-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let link = dir.join("lnk");
        std::os::unix::fs::symlink("hello", &link).unwrap();

        let mut buf5 = [0_u8; 5];
        assert_eq!(crate::readlink_into(&link, &mut buf5).unwrap(), None);
        let mut buf6 = [0_u8; 6];
        assert_eq!(crate::readlink_into(&link, &mut buf6).unwrap(), Some(5));
        assert_eq!(&buf6[..5], b"hello");

        let dir_file = std::fs::File::open(&dir).unwrap();
        use std::os::fd::AsFd;
        assert_eq!(
            crate::readlinkat_into(dir_file.as_fd(), Path::new("lnk"), &mut buf5).unwrap(),
            None
        );
        assert_eq!(
            crate::readlinkat_into(dir_file.as_fd(), Path::new("lnk"), &mut buf6).unwrap(),
            Some(5)
        );
        assert_eq!(&buf6[..5], b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
