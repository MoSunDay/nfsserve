use std::collections::HashMap;
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::nfs::{fattr3, fileid3, nfsstat3};

const NUM_SHARDS: usize = 16;
const SHARD_MASK: usize = NUM_SHARDS - 1;
const MAX_FDS_PER_SHARD: usize = 16; // 256 open FDs max

#[cfg(unix)]
pub(super) use crate::fs_util::ELOOP_ERRNO;

pub struct CachedFile {
    pub file: File,
    pub writable: bool,
    pub mtime_bump: AtomicU64,
}

impl CachedFile {
    #[inline]
    pub fn apply_mtime_bump(attr: &mut fattr3, bump: u64) {
        if bump == 0 {
            return;
        }
        let total_ns = (attr.mtime.nseconds as u64).saturating_add(bump);
        attr.mtime.seconds = attr.mtime.seconds.saturating_add((total_ns / 1_000_000_000) as u32);
        attr.mtime.nseconds = (total_ns % 1_000_000_000) as u32;
        attr.ctime = attr.mtime;
    }

    #[inline]
    pub fn current_bump(&self) -> u64 {
        self.mtime_bump.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn bump_mtime(&self) -> (u64, u64) {
        let prev = self.mtime_bump.fetch_add(1, Ordering::Relaxed);
        (prev, prev + 1)
    }

    #[inline]
    pub fn reset_bump(&self) {
        self.mtime_bump.store(0, Ordering::Relaxed);
    }
}

struct FdEntry {
    handle: Arc<CachedFile>,
    last_used: u64,
}

struct FdShard {
    entries: HashMap<fileid3, FdEntry>,
    local_clock: u64,
}

impl FdShard {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(MAX_FDS_PER_SHARD),
            local_clock: 1,
        }
    }

    #[inline]
    fn next_tick(&mut self) -> u64 {
        self.local_clock = self.local_clock.wrapping_add(1);
        self.local_clock
    }

    fn insert_with_evict(&mut self, id: fileid3, handle: Arc<CachedFile>) {
        if self.entries.len() >= MAX_FDS_PER_SHARD && !self.entries.contains_key(&id) {
            if let Some(oldest_id) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_id);
            }
        }
        let tick = self.next_tick();
        self.entries.insert(id, FdEntry { handle, last_used: tick });
    }
}

/// 16-way sharded LRU cache of open `std::fs::File` handles for stateless `pread`/`pwrite`.
/// Uses per-shard clocks (zero cross-core cache-line contention) and `O_NOFOLLOW` on Unix.
pub struct FdCache {
    shards: [RwLock<FdShard>; NUM_SHARDS],
}

impl FdCache {
    pub fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(FdShard::new())),
        }
    }

    #[inline]
    fn shard_idx(id: fileid3) -> usize {
        (id as usize) & SHARD_MASK
    }

    #[inline]
    pub fn get_existing(&self, id: fileid3) -> Option<Arc<CachedFile>> {
        let shard = self.shards[Self::shard_idx(id)].read().unwrap_or_else(|e| e.into_inner());
        shard.entries.get(&id).map(|e| Arc::clone(&e.handle))
    }

    #[inline]
    pub fn get_existing_writable(&self, id: fileid3) -> Option<Arc<CachedFile>> {
        let shard = self.shards[Self::shard_idx(id)].read().unwrap_or_else(|e| e.into_inner());
        shard
            .entries
            .get(&id)
            .filter(|e| e.handle.writable)
            .map(|e| Arc::clone(&e.handle))
    }

    /// Opens a file via pinned `root_fd` + `openat(O_NOFOLLOW | O_NONBLOCK)` (zero path TOCTOU).
    pub fn get_or_open_at(
        &self,
        id: fileid3,
        root_fd: BorrowedFd<'_>,
        rel: &Path,
        need_write: bool,
    ) -> Result<Arc<CachedFile>, nfsstat3> {
        let idx = Self::shard_idx(id);
        {
            let shard = self.shards[idx].read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = shard.entries.get(&id) {
                if !need_write || entry.handle.writable {
                    return Ok(Arc::clone(&entry.handle));
                }
            }
        }
        let flags = if need_write { libc::O_RDWR } else { libc::O_RDONLY };
        let file = super::dirfd_ops::open_file_at(root_fd, rel, flags, 0)?;
        let handle = Arc::new(CachedFile {
            file,
            writable: need_write,
            mtime_bump: AtomicU64::new(0),
        });
        let mut shard = self.shards[idx].write().unwrap_or_else(|e| e.into_inner());
        shard.insert_with_evict(id, Arc::clone(&handle));
        Ok(handle)
    }

    pub fn invalidate(&self, id: fileid3) {
        let idx = Self::shard_idx(id);
        let mut shard = self.shards[idx].write().unwrap_or_else(|e| e.into_inner());
        shard.entries.remove(&id);
    }

    pub fn invalidate_many(&self, ids: &[fileid3]) {
        for &id in ids {
            self.invalidate(id);
        }
    }
}

pub fn io_err_to_nfsstat(err: io::Error) -> nfsstat3 {
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        match code {
            x if x == ELOOP_ERRNO => return nfsstat3::NFS3ERR_INVAL,
            libc::ENOSPC => return nfsstat3::NFS3ERR_NOSPC,
            libc::EDQUOT => return nfsstat3::NFS3ERR_DQUOT,
            libc::EROFS => return nfsstat3::NFS3ERR_ROFS,
            libc::ENAMETOOLONG => return nfsstat3::NFS3ERR_NAMETOOLONG,
            libc::EFBIG => return nfsstat3::NFS3ERR_FBIG,
            libc::EMLINK => return nfsstat3::NFS3ERR_MLINK,
            libc::EXDEV => return nfsstat3::NFS3ERR_XDEV,
            libc::ESTALE => return nfsstat3::NFS3ERR_STALE,
            libc::EPERM => return nfsstat3::NFS3ERR_PERM,
            libc::EACCES => return nfsstat3::NFS3ERR_ACCES,
            libc::ENOTEMPTY => return nfsstat3::NFS3ERR_NOTEMPTY,
            libc::EEXIST => return nfsstat3::NFS3ERR_EXIST,
            libc::EISDIR => return nfsstat3::NFS3ERR_ISDIR,
            libc::ENOTDIR => return nfsstat3::NFS3ERR_NOTDIR,
            libc::ENOENT => return nfsstat3::NFS3ERR_NOENT,
            libc::EINVAL => return nfsstat3::NFS3ERR_INVAL,
            _ => {},
        }
    }
    match err.kind() {
        io::ErrorKind::NotFound => nfsstat3::NFS3ERR_NOENT,
        io::ErrorKind::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
        io::ErrorKind::AlreadyExists => nfsstat3::NFS3ERR_EXIST,
        io::ErrorKind::InvalidInput => nfsstat3::NFS3ERR_INVAL,
        io::ErrorKind::DirectoryNotEmpty => nfsstat3::NFS3ERR_NOTEMPTY,
        io::ErrorKind::NotADirectory => nfsstat3::NFS3ERR_NOTDIR,
        io::ErrorKind::IsADirectory => nfsstat3::NFS3ERR_ISDIR,
        _ => nfsstat3::NFS3ERR_IO,
    }
}
