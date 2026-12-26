use std::ops::Bound;
use std::os::unix::ffi::OsStrExt;
use std::time::Instant;

use std::sync::atomic::Ordering;

use super::fd_cache::io_err_to_nfsstat;
use super::store::validate_filename;
use super::tls_cache::{coarse_now_ms, get_tls_lookup, put_tls_lookup, put_tls_wire_dir, with_tls_wire_dir};
use super::MirrorFS;
use crate::nfs::{fattr3, fileid3, ftype3, nfsstat3};
use crate::rpc::write_success_reply_header;
use crate::vfs::{DirEntry, NFSFileSystem, ReadDirResult};
use crate::xdr::XDR;

impl MirrorFS {
    pub(super) fn refresh_dir_if_needed(&self, dirid: fileid3) -> Result<(), nfsstat3> {
        {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            if map.dir_children_fresh(dirid, self.meta_ttl)? {
                return Ok(());
            }
        }
        let dir_path = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.get_full_path(dirid)?
        };
        let dir_meta = std::fs::symlink_metadata(&dir_path).map_err(io_err_to_nfsstat)?;
        if !dir_meta.is_dir() {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        }
        let rd = std::fs::read_dir(&dir_path).map_err(io_err_to_nfsstat)?;
        let mut entries = Vec::new();
        for item in rd {
            let Ok(de) = item else { continue };
            let fname = de.file_name();
            let meta = match de.metadata() {
                Ok(m) => m,
                Err(_) => match std::fs::symlink_metadata(de.path()) {
                    Ok(m) => m,
                    Err(_) => continue,
                },
            };
            entries.push((fname, meta));
        }
        let now = Instant::now();
        let removed = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            map.apply_dir_listing(dirid, &dir_meta, entries, now, self.serverid())?
        };
        if !removed.is_empty() {
            self.hot_attrs.invalidate_many(&removed);
            self.invalidate_fds(&removed);
            self.bump_dir_epoch();
        }
        Ok(())
    }

    pub(super) fn readdir_cached(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        max_entries: usize,
    ) -> Result<ReadDirResult, nfsstat3> {
        self.refresh_dir_if_needed(dirid)?;
        let map = self.store.read().unwrap_or_else(|e| e.into_inner());
        let entry = map.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if let Some(ref snap) = entry.dir_snapshot {
            let start_idx = if start_after == 0 {
                0
            } else {
                match snap.binary_search_by_key(&start_after, |e| e.fileid) {
                    Ok(pos) => pos + 1,
                    Err(pos) => pos,
                }
            };
            let end_idx = (start_idx + max_entries).min(snap.len());
            return Ok(ReadDirResult {
                entries: snap[start_idx..end_idx].to_vec(),
                end: end_idx >= snap.len(),
            });
        }
        let children = entry.children.as_ref().ok_or(nfsstat3::NFS3ERR_IO)?;
        let range_start = if start_after > 0 {
            Bound::Excluded(start_after)
        } else {
            Bound::Unbounded
        };
        let mut iter = children.range((range_start, Bound::Unbounded));
        let mut entries = Vec::with_capacity(max_entries.min(children.len()));
        while entries.len() < max_entries {
            let Some(&fid) = iter.next() else { break };
            if let Some(child_ent) = map.id_to_entry.get(&fid) {
                if let Some(fname) = child_ent.rel_path.file_name() {
                    entries.push(DirEntry {
                        fileid: fid,
                        name: fname.as_bytes().into(),
                        attr: child_ent.fsmeta,
                    });
                }
            }
        }
        let end = iter.next().is_none();
        Ok(ReadDirResult { entries, end })
    }

    /// Zero-copy pre-encoded XDR `READDIRPLUS` fast path (O(log N) + 1 memcpy, 0 entry clones).
    pub(super) fn readdirplus_wire_into(
        &self,
        dirid: fileid3,
        cookie: u64,
        dircount: usize,
        maxcount: usize,
        xid: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), nfsstat3> {
        const ENVELOPE: usize = 4 + 88 + 8 + 4 + 4; // status + post_op_attr + verf + list_end + eof
        // Zero-lock, zero-Arc-bounce Thread-Local fast path guarded by dir_epoch + coarse TTL
        let dir_epoch = self.dir_epoch.load(Ordering::Acquire);
        let now_ms = if self.meta_ttl.is_zero() {
            0
        } else {
            coarse_now_ms(self.hot_attrs.epoch_start())
        };
        if !self.meta_ttl.is_zero() && maxcount >= ENVELOPE && dircount > 0 {
            if let Some(res) = with_tls_wire_dir(self.instance_id, dirid, dir_epoch, now_ms, |wire_dir, fresh_dir_attr| {
                let dirversion = (((fresh_dir_attr.mtime.seconds as u64) << 32)
                    | (fresh_dir_attr.mtime.nseconds as u64))
                    .to_be_bytes();
                let reply_start = out.len();
                out.reserve(maxcount.min(131_072) + 32);
                let _ = write_success_reply_header(xid, out);
                let _ = nfsstat3::NFS3_OK.serialize(out);
                let _ = crate::nfs::post_op_attr::attributes(fresh_dir_attr).serialize(out);
                out.extend_from_slice(&dirversion);
                match wire_dir.copy_page_into(cookie, dircount, maxcount - ENVELOPE, out) {
                    Ok((_, eof)) => {
                        out.extend_from_slice(&0u32.to_be_bytes());
                        out.extend_from_slice(&(eof as u32).to_be_bytes());
                        Ok(())
                    },
                    Err(stat) => {
                        out.truncate(reply_start);
                        Err(stat)
                    },
                }
            }) {
                return res;
            }
        }

        let fast = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            let entry = map.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            if !matches!(entry.fsmeta.ftype, ftype3::NF3DIR) {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            }
            if maxcount < ENVELOPE || dircount == 0 {
                return Err(nfsstat3::NFS3ERR_TOOSMALL);
            }
            if map.dir_children_fresh(dirid, self.meta_ttl)? {
                entry.wire_dir.clone().map(|w| (w, entry.fsmeta))
            } else {
                None
            }
        };
        let (wire_dir, fresh_dir_attr) = match fast {
            Some(hit) => hit,
            None => {
                self.refresh_dir_if_needed(dirid)?;
                let map = self.store.read().unwrap_or_else(|e| e.into_inner());
                let entry = map.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
                (entry.wire_dir.clone().ok_or(nfsstat3::NFS3ERR_IO)?, entry.fsmeta)
            },
        };
        if !self.meta_ttl.is_zero() {
            let ep = self.dir_epoch.load(Ordering::Acquire);
            let exp = now_ms.saturating_add(self.meta_ttl.as_millis() as u64);
            put_tls_wire_dir(self.instance_id, dirid, ep, exp, fresh_dir_attr, wire_dir.clone());
        }
        let dirversion = (((fresh_dir_attr.mtime.seconds as u64) << 32)
            | (fresh_dir_attr.mtime.nseconds as u64))
            .to_be_bytes();
        let reply_start = out.len();
        out.reserve(maxcount.min(131_072) + 32);
        let _ = write_success_reply_header(xid, out);
        let _ = nfsstat3::NFS3_OK.serialize(out);
        let _ = crate::nfs::post_op_attr::attributes(fresh_dir_attr).serialize(out);
        out.extend_from_slice(&dirversion);
        match wire_dir.copy_page_into(cookie, dircount, maxcount - ENVELOPE, out) {
            Ok((_, eof)) => {
                out.extend_from_slice(&0u32.to_be_bytes());
                out.extend_from_slice(&(eof as u32).to_be_bytes());
                Ok(())
            },
            Err(stat) => {
                out.truncate(reply_start);
                Err(stat)
            },
        }
    }

    pub(super) fn lookup_bytes_sync(
        &self,
        dirid: fileid3,
        filename: &[u8],
    ) -> Result<(fileid3, Option<fattr3>, Option<fattr3>), nfsstat3> {
        if filename == b"." {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            let dir = map.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            if !matches!(dir.fsmeta.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_NOTDIR); }
            return Ok((dirid, Some(dir.fsmeta), Some(dir.fsmeta)));
        }
        if filename == b".." {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            let (pid, pattr, dattr) = map.parent_of(dirid)?;
            return Ok((pid, Some(pattr), Some(dattr)));
        }
        let os_name = validate_filename(filename)?;
        let dir_epoch = self.dir_epoch.load(Ordering::Acquire);
        let now_ms = if self.meta_ttl.is_zero() { 0 } else { coarse_now_ms(self.hot_attrs.epoch_start()) };
        if !self.meta_ttl.is_zero() {
            if let Some(cid) = get_tls_lookup(self.instance_id, dirid, dir_epoch, now_ms, filename) {
                if let (Some(cattr), Some(dattr)) = (self.hot_attrs.get(cid), self.hot_attrs.get(dirid)) {
                    return Ok((cid, Some(cattr), Some(dattr)));
                }
            }
        }
        let (child_rel, child_full, dir_attr) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            if let Some((cid, cattr, dattr)) = map.lookup_cached(dirid, os_name, self.meta_ttl) {
                self.hot_attrs.put(cid, cattr, self.meta_ttl);
                self.hot_attrs.put(dirid, dattr, self.meta_ttl);
                put_tls_lookup(self.instance_id, dirid, dir_epoch, now_ms, self.meta_ttl, filename, cid);
                return Ok((cid, Some(cattr), Some(dattr)));
            }
            let (rel, full) = map.child_rel_path(dirid, os_name)?;
            let dattr = map.id_to_entry.get(&dirid).map(|e| e.fsmeta);
            (rel, full, dattr)
        };
        let meta = std::fs::symlink_metadata(&child_full).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let now = Instant::now();
        let (fid, fattr, dir_changed) = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            let (fid, fattr) = map.upsert_entry(child_rel, &meta, now);
            let mut chg = false;
            if let Some(dir_ent) = map.id_to_entry.get_mut(&dirid) {
                if let Some(ref mut ch) = dir_ent.children {
                    if ch.insert(fid) {
                        dir_ent.dir_snapshot = None;
                        dir_ent.wire_dir = None;
                        chg = true;
                    }
                }
            }
            (fid, fattr, chg)
        };
        if dir_changed { self.bump_dir_epoch(); }
        self.hot_attrs.put(fid, fattr, self.meta_ttl);
        if let Some(da) = dir_attr { self.hot_attrs.put(dirid, da, self.meta_ttl); }
        put_tls_lookup(self.instance_id, dirid, self.dir_epoch.load(Ordering::Acquire), now_ms, self.meta_ttl, filename, fid);
        Ok((fid, Some(fattr), dir_attr))
    }
}
