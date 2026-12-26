use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use super::fd_cache::CachedFile;
use super::wire_cache::CachedWireDir;
use crate::nfs::{fattr3, fileid3};

const TLS_SLOTS: usize = 4;

static PURGE_GEN: AtomicU64 = AtomicU64::new(0);
static LIVE_INSTANCES: OnceLock<Mutex<HashSet<u64>>> = OnceLock::new();

fn live_set() -> &'static Mutex<HashSet<u64>> {
    LIVE_INSTANCES.get_or_init(|| Mutex::new(HashSet::new()))
}

pub fn register_instance(fs_id: u64) {
    live_set().lock().unwrap_or_else(|e| e.into_inner()).insert(fs_id);
}

pub fn unregister_instance(fs_id: u64) {
    live_set().lock().unwrap_or_else(|e| e.into_inner()).remove(&fs_id);
    PURGE_GEN.fetch_add(1, Ordering::Release);
    purge_local_instance(fs_id);
}

fn purge_local_instance(fs_id: u64) {
    TLS_DIRS.with(|c| {
        for slot in c.borrow_mut().iter_mut() {
            if slot.as_ref().is_some_and(|e| e.fs_id == fs_id) { *slot = None; }
        }
    });
    TLS_FDS.with(|c| {
        for slot in c.borrow_mut().iter_mut() {
            if slot.as_ref().is_some_and(|e| e.fs_id == fs_id) { *slot = None; }
        }
    });
    TLS_LOOKUPS.with(|c| {
        for slot in c.borrow_mut().iter_mut() {
            if slot.as_ref().is_some_and(|e| e.fs_id == fs_id) { *slot = None; }
        }
    });
}

#[inline]
pub fn purge_local_fd(fs_id: u64, fileid: fileid3) {
    TLS_FDS.with(|c| {
        let mut slots = c.borrow_mut();
        let idx = (fileid as usize) & (TLS_SLOTS - 1);
        if slots[idx].as_ref().is_some_and(|e| e.fs_id == fs_id && e.fileid == fileid) {
            slots[idx] = None;
        }
    });
}

#[inline]
fn maybe_sweep_dead_instances() {
    let gen = PURGE_GEN.load(Ordering::Relaxed);
    TLS_SEEN_PURGE.with(|seen| {
        if seen.get() == gen { return; }
        seen.set(gen);
        let live = live_set().lock().unwrap_or_else(|e| e.into_inner());
        TLS_DIRS.with(|c| {
            for slot in c.borrow_mut().iter_mut() {
                if slot.as_ref().is_some_and(|e| !live.contains(&e.fs_id)) { *slot = None; }
            }
        });
        TLS_FDS.with(|c| {
            for slot in c.borrow_mut().iter_mut() {
                if slot.as_ref().is_some_and(|e| !live.contains(&e.fs_id)) { *slot = None; }
            }
        });
        TLS_LOOKUPS.with(|c| {
            for slot in c.borrow_mut().iter_mut() {
                if slot.as_ref().is_some_and(|e| !live.contains(&e.fs_id)) { *slot = None; }
            }
        });
    });
}

#[cfg(target_os = "linux")]
static COARSE_EPOCH_MS: OnceLock<u64> = OnceLock::new();

#[cfg(target_os = "linux")]
#[inline]
fn monotonic_coarse_raw_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC_COARSE, &mut ts); }
    (ts.tv_sec.max(0) as u64).saturating_mul(1000).saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
}

thread_local! {
    static TLS_SEEN_PURGE: Cell<u64> = const { Cell::new(0) };
    static TLS_DIRS: RefCell<[Option<TlsDirEntry>; TLS_SLOTS]> = const { RefCell::new([None, None, None, None]) };
    static TLS_FDS: RefCell<[Option<TlsFdEntry>; TLS_SLOTS]> = const { RefCell::new([None, None, None, None]) };
    static TLS_LOOKUPS: RefCell<[Option<TlsLookupEntry>; TLS_SLOTS]> = const { RefCell::new([None, None, None, None]) };
}

/// Fast monotonic millisecond clock (`CLOCK_MONOTONIC_COARSE` vDSO on Linux: ~4ns, never freezes on low traffic).
#[inline]
pub fn coarse_now_ms(epoch_start: Instant) -> u64 {
    #[cfg(target_os = "linux")]
    {
        let _ = epoch_start;
        let base = *COARSE_EPOCH_MS.get_or_init(monotonic_coarse_raw_ms);
        monotonic_coarse_raw_ms().saturating_sub(base)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Instant::now().saturating_duration_since(epoch_start).as_millis() as u64
    }
}

struct TlsDirEntry {
    fs_id: u64,
    dirid: fileid3,
    dir_epoch: u64,
    expires_ms: u64,
    dir_attr: fattr3,
    wire: Arc<CachedWireDir>,
}

/// Runs `f` on a thread-local cached `(&CachedWireDir, fattr3)` without locks or `Arc` bounce.
/// Immediately drops stale/expired directory buffers to prevent TLS memory retention.
#[inline]
pub fn with_tls_wire_dir<R>(
    fs_id: u64,
    dirid: fileid3,
    dir_epoch: u64,
    now_ms: u64,
    f: impl FnOnce(&CachedWireDir, fattr3) -> R,
) -> Option<R> {
    maybe_sweep_dead_instances();
    TLS_DIRS.with(|cell| {
        let idx = (dirid as usize) & (TLS_SLOTS - 1);
        let stale = {
            let slots = cell.borrow();
            match slots[idx] {
                Some(ref e) if e.fs_id == fs_id && e.dirid == dirid && e.dir_epoch == dir_epoch && now_ms < e.expires_ms => {
                    return Some(f(&e.wire, e.dir_attr));
                },
                Some(ref e) if e.fs_id == fs_id && (e.dir_epoch != dir_epoch || now_ms >= e.expires_ms) => true,
                _ => false,
            }
        };
        if stale { cell.borrow_mut()[idx] = None; }
        None
    })
}

#[inline]
pub fn put_tls_wire_dir(
    fs_id: u64,
    dirid: fileid3,
    dir_epoch: u64,
    expires_ms: u64,
    dir_attr: fattr3,
    wire: Arc<CachedWireDir>,
) {
    TLS_DIRS.with(|cell| {
        let mut slots = cell.borrow_mut();
        let idx = (dirid as usize) & (TLS_SLOTS - 1);
        slots[idx] = Some(TlsDirEntry { fs_id, dirid, dir_epoch, expires_ms, dir_attr, wire });
    });
}

struct TlsFdEntry {
    fs_id: u64,
    fileid: fileid3,
    fd_epoch: u64,
    file: Arc<CachedFile>,
}

/// Runs `f` directly on a thread-local cached `&CachedFile` with ZERO `RwLock` and ZERO `Arc::clone` bounce.
/// Immediately drops stale `fd_epoch` entries so unlinked files' OS FDs are never pinned in TLS.
#[inline]
pub fn with_tls_fd<R>(
    fs_id: u64,
    fileid: fileid3,
    fd_epoch: u64,
    need_write: bool,
    f: impl FnOnce(&CachedFile) -> R,
) -> Option<R> {
    maybe_sweep_dead_instances();
    TLS_FDS.with(|cell| {
        let idx = (fileid as usize) & (TLS_SLOTS - 1);
        let stale = {
            let slots = cell.borrow();
            match slots[idx] {
                Some(ref e) if e.fs_id == fs_id && e.fileid == fileid && e.fd_epoch == fd_epoch && (!need_write || e.file.writable) => {
                    return Some(f(&e.file));
                },
                Some(ref e) if e.fs_id == fs_id && e.fd_epoch != fd_epoch => true,
                _ => false,
            }
        };
        if stale { cell.borrow_mut()[idx] = None; }
        None
    })
}

#[inline]
pub fn put_tls_fd(fs_id: u64, fileid: fileid3, fd_epoch: u64, file: Arc<CachedFile>) {
    TLS_FDS.with(|cell| {
        let mut slots = cell.borrow_mut();
        let idx = (fileid as usize) & (TLS_SLOTS - 1);
        slots[idx] = Some(TlsFdEntry { fs_id, fileid, fd_epoch, file });
    });
}

struct TlsLookupEntry {
    fs_id: u64,
    dirid: fileid3,
    dir_epoch: u64,
    expires_ms: u64,
    name_len: u8,
    name_buf: [u8; 48],
    child_id: fileid3,
}

#[inline]
fn hash_lookup(dirid: fileid3, name: &[u8]) -> usize {
    let mut h = dirid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for &b in name {
        h = (h ^ (b as u64)).wrapping_mul(0x1000_0000_01B3);
    }
    (h as usize) & (TLS_SLOTS - 1)
}

#[inline]
pub fn get_tls_lookup(fs_id: u64, dirid: fileid3, dir_epoch: u64, now_ms: u64, name: &[u8]) -> Option<fileid3> {
    if name.len() > 48 { return None; }
    maybe_sweep_dead_instances();
    let idx = hash_lookup(dirid, name);
    TLS_LOOKUPS.with(|cell| {
        let slots = cell.borrow();
        if let Some(ref e) = slots[idx] {
            if e.fs_id == fs_id
                && e.dirid == dirid
                && e.dir_epoch == dir_epoch
                && now_ms < e.expires_ms
                && e.name_len as usize == name.len()
                && &e.name_buf[..name.len()] == name
            {
                return Some(e.child_id);
            }
        }
        None
    })
}

#[inline]
pub fn put_tls_lookup(
    fs_id: u64,
    dirid: fileid3,
    dir_epoch: u64,
    now_ms: u64,
    ttl: Duration,
    name: &[u8],
    child_id: fileid3,
) {
    if ttl.is_zero() || name.len() > 48 { return; }
    let idx = hash_lookup(dirid, name);
    let mut name_buf = [0u8; 48];
    name_buf[..name.len()].copy_from_slice(name);
    let expires_ms = now_ms.saturating_add(ttl.as_millis() as u64);
    TLS_LOOKUPS.with(|cell| {
        let mut slots = cell.borrow_mut();
        slots[idx] = Some(TlsLookupEntry {
            fs_id, dirid, dir_epoch, expires_ms,
            name_len: name.len() as u8, name_buf, child_id,
        });
    });
}
