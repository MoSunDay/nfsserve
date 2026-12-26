use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::time::Instant;

use std::sync::atomic::Ordering;

use super::dirfd_ops;
use super::fd_cache::{io_err_to_nfsstat, CachedFile};
use super::tls_cache::{put_tls_fd, with_tls_fd};
use super::store::validate_filename;
use super::MirrorFS;
use crate::fs_util::metadata_to_fattr3;
use crate::nfs::{createverf3, fattr3, fileid3, filename3, ftype3, nfsstat3, pre_op_attr, stable_how, wcc_attr};

impl MirrorFS {
    pub(super) fn refresh_stat_sync(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        if let Some(attr) = self.hot_attrs.get(id) {
            return Ok(attr);
        }
        let (path, cached_attr, fresh) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.get_path_and_attr(id, self.meta_ttl)?
        };
        if fresh {
            self.hot_attrs.put(id, cached_attr, self.meta_ttl);
            return Ok(cached_attr);
        }
        let disk_meta = std::fs::symlink_metadata(&path).ok();
        let now = Instant::now();
        let (res, removed) = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            map.apply_stat(id, disk_meta.as_ref(), now)
        };
        match res {
            Ok(attr) => self.hot_attrs.put(id, attr, self.meta_ttl),
            Err(_) => {
                if removed.is_empty() {
                    self.hot_attrs.invalidate(id);
                    self.invalidate_fd(id);
                } else {
                    self.hot_attrs.invalidate_many(&removed);
                    self.invalidate_fds(&removed);
                }
                self.bump_dir_epoch();
            },
        }
        res
    }


    /// Zero-copy `pread` directly into `dst` (connection's pre-warmed output buffer),
    /// skipping `fstat` when cached metadata is within `meta_ttl`.
    pub(super) fn read_into_cached(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
        dst: &mut Vec<u8>,
    ) -> Result<(usize, bool, Option<fattr3>), nfsstat3> {
        let fd_epoch = self.fd_epoch.load(Ordering::Acquire);
        if let Some(hot_attr) = self.hot_attrs.get(id) {
            if matches!(hot_attr.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_ISDIR); }
            if !matches!(hot_attr.ftype, ftype3::NF3REG) { return Err(nfsstat3::NFS3ERR_INVAL); }
            if let Some(res) = with_tls_fd(self.instance_id, id, fd_epoch, false, |cached| {
                pread_into_buf(cached, hot_attr, offset, count, dst)
            }) {
                return res;
            }
            let c = if let Some(c) = self.fd_cache.get_existing(id) {
                c
            } else {
                let rel = { let map = self.store.read().unwrap_or_else(|e| e.into_inner()); map.get_rel_path(id)? };
                self.fd_cache.get_or_open_at(id, self.root_fd.as_fd(), &rel, false)?
            };
            put_tls_fd(self.instance_id, id, fd_epoch, c.clone());
            return pread_into_buf(&c, hot_attr, offset, count, dst);
        }
        let (cached, attr) = {
            let (rel, cached_attr, fresh) = {
                let map = self.store.read().unwrap_or_else(|e| e.into_inner());
                let (_, a, f) = map.get_path_and_attr(id, self.meta_ttl)?;
                (map.get_rel_path(id)?, a, f)
            };
            if matches!(cached_attr.ftype, ftype3::NF3DIR) {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            }
            if !matches!(cached_attr.ftype, ftype3::NF3REG) {
                return Err(nfsstat3::NFS3ERR_INVAL);
            }
            let c = self.fd_cache.get_or_open_at(id, self.root_fd.as_fd(), &rel, false)?;
            let a = if fresh {
                cached_attr
            } else {
                let meta = c.file.metadata().map_err(io_err_to_nfsstat)?;
                if meta.is_dir() {
                    return Err(nfsstat3::NFS3ERR_ISDIR);
                }
                metadata_to_fattr3(id, &meta)
            };
            self.hot_attrs.put(id, a, self.meta_ttl);
            (c, a)
        };
        put_tls_fd(self.instance_id, id, fd_epoch, cached.clone());
        pread_into_buf(&cached, attr, offset, count, dst)
    }

    pub(super) fn read_at_cached(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool, Option<fattr3>), nfsstat3> {
        let mut buf = Vec::new();
        let (_, eof, attr) = self.read_into_cached(id, offset, count, &mut buf)?;
        Ok((buf, eof, attr))
    }

    /// Lock-free / read-lock fast-path `pwrite`: for `UNSTABLE` overwrites within cached file size,
    /// avoids `fstat` and global `FSMap` write-lock contention completely.
    pub(super) fn write_at_cached(
        &self,
        id: fileid3,
        offset: u64,
        data: &[u8],
        stable: stable_how,
    ) -> Result<(fattr3, stable_how), nfsstat3> {
        let (_, attr, committed) = self.write_with_wcc_cached(id, offset, data, stable)?;
        Ok((attr, committed))
    }

    pub(super) fn write_with_wcc_cached(
        &self,
        id: fileid3,
        offset: u64,
        data: &[u8],
        stable: stable_how,
    ) -> Result<(pre_op_attr, fattr3, stable_how), nfsstat3> {
        let fd_epoch = self.fd_epoch.load(Ordering::Acquire);
        let end_off_chk = offset.saturating_add(data.len() as u64);
        if matches!(stable, stable_how::UNSTABLE) {
            if let Some(hot_attr) = self.hot_attrs.get(id) {
                if matches!(hot_attr.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_ISDIR); }
                if !matches!(hot_attr.ftype, ftype3::NF3REG) { return Err(nfsstat3::NFS3ERR_INVAL); }
                if end_off_chk <= hot_attr.size {
                    if let Some(res) = with_tls_fd(self.instance_id, id, fd_epoch, true, |cached| {
                        pwrite_all(&cached.file, offset, data)?;
                        let _ = cached.bump_mtime();
                        let pre = pre_op_attr::attributes(wcc_attr { size: hot_attr.size, mtime: hot_attr.mtime, ctime: hot_attr.ctime });
                        let mut after = hot_attr;
                        CachedFile::apply_mtime_bump(&mut after, 1);
                        self.hot_attrs.put(id, after, self.meta_ttl);
                        Ok((pre, after, stable_how::UNSTABLE))
                    }) {
                        return res;
                    }
                }
            }
        }
        let (cached, cached_attr, fresh, from_hot) = if let Some(hot_attr) = self.hot_attrs.get(id) {
            if matches!(hot_attr.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_ISDIR); }
            if !matches!(hot_attr.ftype, ftype3::NF3REG) { return Err(nfsstat3::NFS3ERR_INVAL); }
            let c = if let Some(c) = self.fd_cache.get_existing_writable(id) { c } else {
                let rel = { let map = self.store.read().unwrap_or_else(|e| e.into_inner()); map.get_rel_path(id)? };
                self.fd_cache.get_or_open_at(id, self.root_fd.as_fd(), &rel, true)?
            };
            put_tls_fd(self.instance_id, id, fd_epoch, c.clone());
            (c, hot_attr, true, true)
        } else {
            let (rel, attr, is_fresh) = {
                let map = self.store.read().unwrap_or_else(|e| e.into_inner());
                let (_, a, f) = map.get_path_and_attr(id, self.meta_ttl)?;
                (map.get_rel_path(id)?, a, f)
            };
            if matches!(attr.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_ISDIR); }
            if !matches!(attr.ftype, ftype3::NF3REG) { return Err(nfsstat3::NFS3ERR_INVAL); }
            (self.fd_cache.get_or_open_at(id, self.root_fd.as_fd(), &rel, true)?, attr, is_fresh, false)
        };
        let mut pre_attr = cached_attr;
        if !from_hot {
            CachedFile::apply_mtime_bump(&mut pre_attr, cached.current_bump());
        }
        let pre = pre_op_attr::attributes(wcc_attr {
            size: pre_attr.size,
            mtime: pre_attr.mtime,
            ctime: pre_attr.ctime,
        });

        pwrite_all(&cached.file, offset, data)?;
        let end_off = offset.saturating_add(data.len() as u64);
        if matches!(stable, stable_how::UNSTABLE) && fresh && end_off <= cached_attr.size {
            let (_, next_bump) = cached.bump_mtime();
            let mut after_attr = if from_hot { pre_attr } else { cached_attr };
            CachedFile::apply_mtime_bump(&mut after_attr, if from_hot { 1 } else { next_bump });
            self.hot_attrs.put(id, after_attr, self.meta_ttl);
            return Ok((pre, after_attr, stable_how::UNSTABLE));
        }

        let committed = match stable {
            stable_how::UNSTABLE => stable_how::UNSTABLE,
            stable_how::DATA_SYNC => {
                cached.file.sync_data().map_err(io_err_to_nfsstat)?;
                stable_how::DATA_SYNC
            },
            stable_how::FILE_SYNC => {
                cached.file.sync_all().map_err(io_err_to_nfsstat)?;
                stable_how::FILE_SYNC
            },
        };
        cached.reset_bump();
        let meta = cached.file.metadata().map_err(io_err_to_nfsstat)?;
        let fattr = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            map.update_file_meta(id, &meta, Instant::now())
        };
        self.hot_attrs.put(id, fattr, self.meta_ttl);
        self.bump_dir_epoch();
        Ok((pre, fattr, committed))
    }

    pub(super) fn create_exclusive_sync(
        &self,
        dirid: fileid3,
        filename: &filename3,
        verf: createverf3,
    ) -> Result<fileid3, nfsstat3> {
        let os_name = validate_filename(filename)?;
        let (child_rel, child_full) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.child_rel_path(dirid, os_name)?
        };
        match dirfd_ops::open_file_at(self.root_fd.as_fd(), &child_rel, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600) {
            Ok(_) => {
                let (fid, _) = self.register_created(dirid, child_rel, &child_full)?;
                let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
                if let Some(ent) = map.id_to_entry.get_mut(&fid) {
                    ent.exclusive_verf = Some(verf);
                }
                Ok(fid)
            },
            Err(nfsstat3::NFS3ERR_EXIST) => {
                let map = self.store.read().unwrap_or_else(|e| e.into_inner());
                if let Some(&fid) = map.path_to_id.get(&child_rel) {
                    if let Some(ent) = map.id_to_entry.get(&fid) {
                        if ent.exclusive_verf == Some(verf) {
                            return Ok(fid);
                        }
                    }
                }
                Err(nfsstat3::NFS3ERR_EXIST)
            },
            Err(e) => Err(e),
        }
    }

    pub(super) fn link_sync(
        &self,
        file_id: fileid3,
        dirid: fileid3,
        filename: &filename3,
    ) -> Result<fattr3, nfsstat3> {
        let os_name = validate_filename(filename)?;
        let (src_rel, src_full, child_rel, child_full) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            let (sp, _, _) = map.get_path_and_attr(file_id, self.meta_ttl)?;
            let sr = map.get_rel_path(file_id)?;
            let (rel, full) = map.child_rel_path(dirid, os_name)?;
            (sr, sp, rel, full)
        };
        dirfd_ops::linkat_confined(self.root_fd.as_fd(), &src_rel, &child_rel)?;
        let _ = self.register_created(dirid, child_rel, &child_full)?;
        let src_meta = std::fs::symlink_metadata(&src_full).map_err(io_err_to_nfsstat)?;
        let fattr = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            map.update_file_meta(file_id, &src_meta, Instant::now())
        };
        self.hot_attrs.put(file_id, fattr, self.meta_ttl);
        self.bump_dir_epoch();
        Ok(fattr)
    }

    pub(super) fn register_created(
        &self,
        dirid: fileid3,
        child_rel: PathBuf,
        child_full: &PathBuf,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let meta = std::fs::symlink_metadata(child_full).map_err(io_err_to_nfsstat)?;
        let now = Instant::now();
        let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
        let (fid, fattr) = map.upsert_entry(child_rel, &meta, now);
        let dir_path = map.get_full_path(dirid)?;
        let dir_meta = std::fs::symlink_metadata(&dir_path).ok();
        if let Some(dir_ent) = map.id_to_entry.get_mut(&dirid) {
            if let Some(ref mut ch) = dir_ent.children {
                ch.insert(fid);
            }
            dir_ent.dir_snapshot = None;
            dir_ent.wire_dir = None;
            if let Some(ref dm) = dir_meta {
                let df = metadata_to_fattr3(dirid, dm);
                dir_ent.fsmeta = df;
                dir_ent.last_stat = now;
                if dir_ent.children.is_some() {
                    dir_ent.children_meta = df;
                }
            }
        }
        self.hot_attrs.put(fid, fattr, self.meta_ttl);
        self.hot_attrs.invalidate(dirid);
        self.bump_dir_epoch();
        Ok((fid, fattr))
    }

    pub(super) fn refresh_parent_dir_meta(&self, dirid: fileid3) {
        let dp = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.get_full_path(dirid).ok()
        };
        if let Some(dp) = dp {
            if let Ok(dm) = std::fs::symlink_metadata(&dp) {
                self.store
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .refresh_dir_meta(dirid, &dm, Instant::now());
                self.hot_attrs.invalidate(dirid);
                self.bump_dir_epoch();
            }
        }
    }


}

#[inline]
fn pread_into_buf(cached: &CachedFile, attr: fattr3, offset: u64, count: u32, dst: &mut Vec<u8>) -> Result<(usize, bool, Option<fattr3>), nfsstat3> {
    let file_len = attr.size;
    if offset >= file_len || count == 0 { return Ok((0, offset >= file_len, Some(attr))); }
    let to_read = (count as u64).min(file_len - offset) as usize;
    let base = dst.len();
    dst.resize(base + to_read, 0);
    let mut done = 0usize;
    while done < to_read {
        match cached.file.read_at(&mut dst[base + done..base + to_read], offset + done as u64) {
            Ok(0) => break,
            Ok(n) => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => { dst.truncate(base); return Err(io_err_to_nfsstat(e)); },
        }
    }
    dst.truncate(base + done);
    let eof = offset.saturating_add(done as u64) >= file_len || done < to_read;
    Ok((done, eof, Some(attr)))
}

#[inline]
fn pwrite_all(file: &std::fs::File, offset: u64, data: &[u8]) -> Result<(), nfsstat3> {
    let mut written = 0usize;
    while written < data.len() {
        match file.write_at(&data[written..], offset + written as u64) {
            Ok(0) => return Err(nfsstat3::NFS3ERR_IO),
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_err_to_nfsstat(e)),
        }
    }
    Ok(())
}
