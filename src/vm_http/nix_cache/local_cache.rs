//! Read regular files from a local Nix cache with a size limit. A symlink at the
//! requested filename counts as a miss.

use std::path::Path;
use writ_core::byte_size::ByteSize;

/// Result of reading a local cache entry.
pub(super) enum LocalCacheFile {
    /// No regular file at this path.
    Missing,
    /// The file exceeds the configured byte limit.
    TooLarge,
    /// An I/O error prevented the lookup or read.
    Io(std::io::Error),
    /// Complete contents within the size limit.
    Bytes(Vec<u8>),
}

/// `lstat` of a local-archive entry, classifying it without opening anything.
enum LocalCacheLstat {
    /// Absent, or not a *regular* file (a symlink, FIFO, directory, socket, …).
    /// Treated as a miss.
    Missing,
    Io(std::io::Error),
    /// A regular file of this byte length.
    RegularFile {
        len: u64,
    },
}

/// Check the length for `HEAD` without following a symlink or opening a FIFO.
async fn lstat_local_cache_file(path: &Path) -> LocalCacheLstat {
    match tokio::fs::symlink_metadata(path).await {
        Ok(metadata) if metadata.file_type().is_file() => LocalCacheLstat::RegularFile {
            len: metadata.len(),
        },
        Ok(_) => LocalCacheLstat::Missing,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => LocalCacheLstat::Missing,
        Err(err) => LocalCacheLstat::Io(err),
    }
}

/// Read a regular file up to `max` bytes, even if it grows during the read. A
/// missing file or final symlink returns [`LocalCacheFile::Missing`].
pub(super) async fn read_local_cache_file(path: &Path, max: ByteSize) -> LocalCacheFile {
    use tokio::io::AsyncReadExt as _;

    // Checking the filename first would leave time to swap the file before we
    // open it. Refuse a final symlink, avoid blocking on a FIFO, then check the
    // actual descriptor below.
    let file = match tokio::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .await
    {
        Ok(file) => file,
        // Absent, or a final-component symlink refused by `O_NOFOLLOW` (ELOOP):
        // a local miss. (`ErrorKind::FilesystemLoop` is still unstable, so match
        // the errno directly.)
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                || err.raw_os_error() == Some(libc::ELOOP) =>
        {
            return LocalCacheFile::Missing;
        }
        Err(err) => return LocalCacheFile::Io(err),
    };
    match file.metadata().await {
        // Only a regular file can supply a cache entry.
        Ok(metadata) if metadata.file_type().is_file() => {}
        Ok(_) => return LocalCacheFile::Missing,
        Err(err) => return LocalCacheFile::Io(err),
    }
    // Read one extra byte so a file exactly at the limit succeeds.
    let cap = max.saturating_add(ByteSize::from_bytes(1));
    let mut body = Vec::new();
    if let Err(err) = file.take(cap.get()).read_to_end(&mut body).await {
        return LocalCacheFile::Io(err);
    }
    if ByteSize::of(body.len()) > max {
        return LocalCacheFile::TooLarge;
    }
    LocalCacheFile::Bytes(body)
}

/// Result of checking a local NAR's length for `HEAD`.
pub(super) enum LocalCacheStat {
    Missing,
    TooLarge,
    Io(std::io::Error),
    Len(u64),
}

/// Return the length without reading the file. Missing paths and non-regular
/// files, including symlinks, give [`LocalCacheStat::Missing`].
pub(super) async fn stat_local_cache_file(path: &Path, max: ByteSize) -> LocalCacheStat {
    match lstat_local_cache_file(path).await {
        LocalCacheLstat::Missing => LocalCacheStat::Missing,
        LocalCacheLstat::Io(err) => LocalCacheStat::Io(err),
        LocalCacheLstat::RegularFile { len } if ByteSize::from_bytes(len) > max => {
            LocalCacheStat::TooLarge
        }
        LocalCacheLstat::RegularFile { len } => LocalCacheStat::Len(len),
    }
}

/// Identify the local file in the audit log with a `file://` URL.
pub(super) fn local_file_url(path: &Path) -> String {
    format!("file://{}", path.display())
}
