use std::sync::atomic::{fence, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::tls_cache::coarse_now_ms;
use crate::nfs::{fattr3, fileid3, ftype3, nfsstat3, nfstime3, specdata3};
use crate::vfs::DirEntry;
use crate::xdr::XDR;

#[derive(Copy, Clone, Debug)]
struct WireEntryIdx {
    fileid: fileid3,
    wire_end: usize,
    cum_dircount: usize,
}

/// Pre-encoded XDR `entryplus3` directory page for zero-copy `READDIRPLUS` serving.
/// Serves arbitrary paginated slices in O(log N) + 1 contiguous `memcpy` with 0 allocations.
#[derive(Debug)]
pub struct CachedWireDir {
    wire: Vec<u8>,
    index: Vec<WireEntryIdx>,
}

impl CachedWireDir {
    pub fn build(entries: &[DirEntry], _serverid: [u8; 8]) -> Arc<Self> {
        let mut wire = Vec::with_capacity(entries.len().saturating_mul(160));
        let mut index = Vec::with_capacity(entries.len());
        let mut cum_dc: usize = 0;

        for e in entries {
            let name_len = e.name.len();
            // value_follows=true(4) + fileid(8) + name_xdr + cookie(8) + attr_follows(4) + fattr3(84)
            // + fh_follows(4) + fh_len=16(4) + mac_tag_le(8) + fileid_le(8)
            wire.extend_from_slice(&1u32.to_be_bytes());
            wire.extend_from_slice(&e.fileid.to_be_bytes());
            let _ = e.name.serialize(&mut wire);
            wire.extend_from_slice(&e.fileid.to_be_bytes());
            wire.extend_from_slice(&1u32.to_be_bytes());
            let _ = e.attr.serialize(&mut wire);
            let mut fh_bytes = [0u8; 16];
            crate::vfs::default_encode_fh_bytes(e.fileid, &mut fh_bytes);
            let mut fh = [0u8; 24];
            fh[0..4].copy_from_slice(&1u32.to_be_bytes()); // fh_follows = true
            fh[4..8].copy_from_slice(&16u32.to_be_bytes()); // fh len = 16
            fh[8..24].copy_from_slice(&fh_bytes);
            wire.extend_from_slice(&fh);

            let dc = 8 + 4 + name_len + 8;
            cum_dc = cum_dc.saturating_add(dc);
            index.push(WireEntryIdx {
                fileid: e.fileid,
                wire_end: wire.len(),
                cum_dircount: cum_dc,
            });
        }

        Arc::new(Self { wire, index })
    }

    /// Copies the maximal contiguous range of pre-encoded XDR `entryplus3` bytes after `start_after`
    /// fitting within `max_wire_bytes` and `max_dircount` directly into `out`.
    /// Returns `(entries_written, eof)` or `Err(NFS3ERR_TOOSMALL)` if 0 entries fit when non-empty.
    #[inline]
    pub fn copy_page_into(
        &self,
        start_after: fileid3,
        max_dircount: usize,
        max_wire_bytes: usize,
        out: &mut Vec<u8>,
    ) -> Result<(usize, bool), nfsstat3> {
        let start_idx = if start_after == 0 {
            0
        } else {
            match self.index.binary_search_by_key(&start_after, |e| e.fileid) {
                Ok(pos) => pos + 1,
                Err(pos) => pos,
            }
        };
        if start_idx >= self.index.len() {
            return Ok((0, true));
        }

        let wire_base = if start_idx == 0 { 0usize } else { self.index[start_idx - 1].wire_end };
        let dc_base = if start_idx == 0 { 0usize } else { self.index[start_idx - 1].cum_dircount };

        let tail = &self.index[start_idx..];
        let count = tail.partition_point(|e| {
            e.wire_end.saturating_sub(wire_base) <= max_wire_bytes
                && e.cum_dircount.saturating_sub(dc_base) <= max_dircount
        });
        if count == 0 {
            return Err(nfsstat3::NFS3ERR_TOOSMALL);
        }

        let end_idx = start_idx + count;
        let wire_end = self.index[end_idx - 1].wire_end;
        out.extend_from_slice(&self.wire[wire_base..wire_end]);
        Ok((count, end_idx >= self.index.len()))
    }
}

const HOT_SLOTS: usize = 256;
const HOT_MASK: usize = HOT_SLOTS - 1;

#[repr(align(64))]
struct HotAttrSlot {
    seq: AtomicU64,
    fileid: AtomicU64,
    expires_ms: AtomicU64,
    ftype_mode: AtomicU64,
    nlink_uid: AtomicU64,
    gid: AtomicU64,
    fsid: AtomicU64,
    size: AtomicU64,
    used: AtomicU64,
    rdev: AtomicU64,
    atime: AtomicU64,
    mtime: AtomicU64,
    ctime: AtomicU64,
}

impl HotAttrSlot {
    fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            fileid: AtomicU64::new(0),
            expires_ms: AtomicU64::new(0),
            ftype_mode: AtomicU64::new(0),
            nlink_uid: AtomicU64::new(0),
            gid: AtomicU64::new(0),
            fsid: AtomicU64::new(0),
            size: AtomicU64::new(0),
            used: AtomicU64::new(0),
            rdev: AtomicU64::new(0),
            atime: AtomicU64::new(0),
            mtime: AtomicU64::new(0),
            ctime: AtomicU64::new(0),
        }
    }
}

#[inline]
fn ftype_to_u32(ft: ftype3) -> u32 {
    match ft {
        ftype3::NF3REG => 1,
        ftype3::NF3DIR => 2,
        ftype3::NF3BLK => 3,
        ftype3::NF3CHR => 4,
        ftype3::NF3LNK => 5,
        ftype3::NF3SOCK => 6,
        ftype3::NF3FIFO => 7,
    }
}

#[inline]
fn u32_to_ftype(v: u32) -> ftype3 {
    match v {
        1 => ftype3::NF3REG,
        2 => ftype3::NF3DIR,
        3 => ftype3::NF3BLK,
        4 => ftype3::NF3CHR,
        5 => ftype3::NF3LNK,
        6 => ftype3::NF3SOCK,
        _ => ftype3::NF3FIFO,
    }
}

#[inline]
fn pack_time(t: nfstime3) -> u64 {
    ((t.seconds as u64) << 32) | (t.nseconds as u64)
}

#[inline]
fn unpack_time(v: u64) -> nfstime3 {
    nfstime3 {
        seconds: (v >> 32) as u32,
        nseconds: v as u32,
    }
}

/// 100% safe lock-free direct-mapped Seqlock attribute cache.
/// Readers perform ZERO locks and ZERO atomic RMW writes (pure MESI Shared cache lines across all cores).
pub struct HotAttrCache {
    epoch: Instant,
    slots: Box<[HotAttrSlot]>,
}

impl HotAttrCache {
    pub fn new() -> Self {
        let mut v = Vec::with_capacity(HOT_SLOTS);
        for _ in 0..HOT_SLOTS {
            v.push(HotAttrSlot::new());
        }
        Self {
            epoch: Instant::now(),
            slots: v.into_boxed_slice(),
        }
    }

    #[inline]
    pub fn epoch_start(&self) -> Instant {
        self.epoch
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        coarse_now_ms(self.epoch)
    }

    #[inline]
    fn slot(&self, id: fileid3) -> &HotAttrSlot {
        let hash = (id.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as usize;
        &self.slots[(hash ^ (id as usize)) & HOT_MASK]
    }

    #[inline]
    pub fn get(&self, id: fileid3) -> Option<fattr3> {
        let slot = self.slot(id);
        let s1 = slot.seq.load(Ordering::Acquire);
        if s1 == 0 || (s1 & 1) != 0 {
            return None;
        }
        let fid = slot.fileid.load(Ordering::Relaxed);
        if fid != id {
            return None;
        }
        let exp = slot.expires_ms.load(Ordering::Relaxed);
        if self.now_ms() >= exp {
            return None;
        }
        let fm = slot.ftype_mode.load(Ordering::Relaxed);
        let nu = slot.nlink_uid.load(Ordering::Relaxed);
        let gid = slot.gid.load(Ordering::Relaxed) as u32;
        let fsid = slot.fsid.load(Ordering::Relaxed);
        let size = slot.size.load(Ordering::Relaxed);
        let used = slot.used.load(Ordering::Relaxed);
        let rdev = slot.rdev.load(Ordering::Relaxed);
        let atime = slot.atime.load(Ordering::Relaxed);
        let mtime = slot.mtime.load(Ordering::Relaxed);
        let ctime = slot.ctime.load(Ordering::Relaxed);
        fence(Ordering::Acquire);
        if slot.seq.load(Ordering::Relaxed) != s1 {
            return None;
        }
        Some(fattr3 {
            ftype: u32_to_ftype((fm >> 32) as u32),
            mode: fm as u32,
            nlink: (nu >> 32) as u32,
            uid: nu as u32,
            gid,
            size,
            used,
            rdev: specdata3 {
                specdata1: (rdev >> 32) as u32,
                specdata2: rdev as u32,
            },
            fsid,
            fileid: fid,
            atime: unpack_time(atime),
            mtime: unpack_time(mtime),
            ctime: unpack_time(ctime),
        })
    }

    /// Updates a slot (must only be called when `ttl > 0`; serialized via `seq` CAS or caller lock).
    pub fn put(&self, id: fileid3, attr: fattr3, ttl: Duration) {
        if ttl.is_zero() || id == 0 {
            return;
        }
        let exp = self.now_ms().saturating_add(ttl.as_millis() as u64);
        let slot = self.slot(id);
        // Acquire exclusive write token on this slot via CAS on even seq
        let mut s = slot.seq.load(Ordering::Relaxed);
        loop {
            if (s & 1) != 0 {
                // Another writer updating this slot; skip opportunistic cache fill
                return;
            }
            match slot.seq.compare_exchange_weak(s, s + 1, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => break,
                Err(cur) => s = cur,
            }
        }
        slot.fileid.store(id, Ordering::Relaxed);
        slot.expires_ms.store(exp, Ordering::Relaxed);
        slot.ftype_mode.store(((ftype_to_u32(attr.ftype) as u64) << 32) | (attr.mode as u64), Ordering::Relaxed);
        slot.nlink_uid.store(((attr.nlink as u64) << 32) | (attr.uid as u64), Ordering::Relaxed);
        slot.gid.store(attr.gid as u64, Ordering::Relaxed);
        slot.fsid.store(attr.fsid, Ordering::Relaxed);
        slot.size.store(attr.size, Ordering::Relaxed);
        slot.used.store(attr.used, Ordering::Relaxed);
        slot.rdev.store(((attr.rdev.specdata1 as u64) << 32) | (attr.rdev.specdata2 as u64), Ordering::Relaxed);
        slot.atime.store(pack_time(attr.atime), Ordering::Relaxed);
        slot.mtime.store(pack_time(attr.mtime), Ordering::Relaxed);
        slot.ctime.store(pack_time(attr.ctime), Ordering::Relaxed);
        slot.seq.store(s + 2, Ordering::Release);
    }

    pub fn invalidate(&self, id: fileid3) {
        let slot = self.slot(id);
        for tries in 0..4096u32 {
            let s = slot.seq.load(Ordering::Relaxed);
            if (s & 1) != 0 {
                if tries < 64 { std::hint::spin_loop(); } else { std::thread::yield_now(); }
                continue;
            }
            if slot.seq.compare_exchange_weak(s, s + 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                if slot.fileid.load(Ordering::Relaxed) == id {
                    slot.fileid.store(0, Ordering::Relaxed);
                    slot.expires_ms.store(0, Ordering::Relaxed);
                }
                slot.seq.store(s + 2, Ordering::Release);
                return;
            }
        }
    }

    pub fn invalidate_many(&self, ids: &[fileid3]) {
        for &id in ids {
            self.invalidate(id);
        }
    }
}

impl Default for HotAttrCache {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_hot_attr_preserves_64bit_fsid() {
        let cache = HotAttrCache::new();
        let attr = fattr3 { fileid: 42, fsid: 0x1234_5678_9ABC_DEF0, ..Default::default() };
        cache.put(42, attr, Duration::from_secs(10));
        assert_eq!(cache.get(42).unwrap().fsid, 0x1234_5678_9ABC_DEF0);
    }
}
