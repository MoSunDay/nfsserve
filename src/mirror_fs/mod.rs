mod dir_ops;
mod dirfd_ops;
mod fd_cache;
mod io_ops;
mod store;
mod tls_cache;
pub mod wire_cache;

pub use wire_cache::CachedWireDir;

use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::fs_util::{file_setattr, path_setattr, sanitize_mode};
use crate::nfs::*;
use crate::vfs::{default_encode_fh_bytes, default_fh_bytes_to_id, default_write_xdr_fh, LookupAttrResult, NFSFileSystem, ReadDirResult, ReadIntoResult, VFSCapabilities};
use fd_cache::{io_err_to_nfsstat, FdCache};
use wire_cache::HotAttrCache;
use store::{validate_filename, FSMap, ROOT_FILEID};

const DEFAULT_META_TTL: Duration = Duration::from_millis(250);
static NEXT_MIRROR_ID: AtomicU64 = AtomicU64::new(1);

/// High-performance local filesystem mirroring backend with `RwLock` metadata caching,
/// sharded LRU open-FD caching (`pread`/`pwrite`), path-traversal protection,
/// and RFC 1813 `UNSTABLE`/`DATA_SYNC`/`FILE_SYNC` + `COMMIT` support.
pub struct MirrorFS {
    pub(super) instance_id: u64,
    pub(super) meta_ttl: Duration,
    pub(super) root_fd: OwnedFd,
    pub(super) store: RwLock<FSMap>,
    pub(super) fd_cache: FdCache,
    pub(super) hot_attrs: HotAttrCache,
    pub(super) dir_epoch: AtomicU64,
    pub(super) fd_epoch: AtomicU64,
}

impl MirrorFS {
    pub fn try_new(root: PathBuf) -> std::io::Result<Self> {
        Self::try_with_meta_ttl(root, DEFAULT_META_TTL)
    }

    pub fn try_with_meta_ttl(root: PathBuf, meta_ttl: Duration) -> std::io::Result<Self> {
        let store = FSMap::try_new(root.clone())?;
        let root_fd = dirfd_ops::open_root_dirfd(&root)?;
        let instance_id = NEXT_MIRROR_ID.fetch_add(1, Ordering::Relaxed);
        tls_cache::register_instance(instance_id);
        Ok(Self {
            instance_id,
            meta_ttl,
            root_fd,
            store: RwLock::new(store),
            fd_cache: FdCache::new(),
            hot_attrs: HotAttrCache::new(),
            dir_epoch: AtomicU64::new(1),
            fd_epoch: AtomicU64::new(1),
        })
    }

    pub fn new(root: PathBuf) -> Self {
        Self::try_new(root).expect("MirrorFS root directory must exist")
    }

    pub fn with_meta_ttl(root: PathBuf, meta_ttl: Duration) -> Self {
        Self::try_with_meta_ttl(root, meta_ttl).expect("MirrorFS root directory must exist")
    }

    #[inline]
    pub(super) fn bump_dir_epoch(&self) { self.dir_epoch.fetch_add(1, Ordering::Release); }
    #[inline]
    pub(super) fn invalidate_fd(&self, id: fileid3) {
        self.fd_cache.invalidate(id);
        tls_cache::purge_local_fd(self.instance_id, id);
        self.fd_epoch.fetch_add(1, Ordering::Release);
    }
    #[inline]
    pub(super) fn invalidate_fds(&self, ids: &[fileid3]) {
        if !ids.is_empty() {
            self.fd_cache.invalidate_many(ids);
            for &id in ids { tls_cache::purge_local_fd(self.instance_id, id); }
            self.fd_epoch.fetch_add(1, Ordering::Release);
        }
    }

    fn unlink_sync(&self, dirid: fileid3, name: &filename3, expect_dir: bool) -> Result<(), nfsstat3> {
        let os_name = validate_filename(name)?;
        let (child_rel, _) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.child_rel_path(dirid, os_name)?
        };
        dirfd_ops::unlinkat_checked(self.root_fd.as_fd(), &child_rel, expect_dir)?;
        let removed = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            if let Some(&fid) = map.path_to_id.get(&child_rel) {
                let ids = map.delete_entry(fid);
                if let Some(dir_ent) = map.id_to_entry.get_mut(&dirid) {
                    if let Some(ref mut ch) = dir_ent.children { ch.remove(&fid); }
                }
                ids
            } else { Vec::new() }
        };
        self.refresh_parent_dir_meta(dirid);
        self.hot_attrs.invalidate_many(&removed);
        self.invalidate_fds(&removed);
        Ok(())
    }
}

impl Drop for MirrorFS {
    fn drop(&mut self) {
        tls_cache::unregister_instance(self.instance_id);
    }
}

#[async_trait]
impl NFSFileSystem for MirrorFS {
    fn root_dir(&self) -> fileid3 {
        ROOT_FILEID
    }

    fn capabilities(&self) -> VFSCapabilities {
        VFSCapabilities::ReadWrite
    }

    fn id_to_fh_into(&self, id: fileid3, out: &mut Vec<u8>) {
        let mut buf = [0u8; 16];
        default_encode_fh_bytes(id, &mut buf);
        out.clear();
        out.extend_from_slice(&buf);
    }

    fn fh_bytes_to_id(&self, fh_bytes: &[u8]) -> Result<fileid3, nfsstat3> {
        default_fh_bytes_to_id(fh_bytes)
    }

    fn write_xdr_fh(&self, id: fileid3, out: &mut Vec<u8>) {
        default_write_xdr_fh(id, out);
    }

    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        let (fid, _, _) = self.lookup_with_attr(dirid, filename).await?;
        Ok(fid)
    }

    async fn lookup_with_attr(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> Result<(fileid3, Option<fattr3>, Option<fattr3>), nfsstat3> {
        self.lookup_bytes_with_attr(dirid, filename.as_ref()).await
    }

    async fn lookup_bytes_with_attr(&self, dirid: fileid3, filename: &[u8]) -> LookupAttrResult {
        self.lookup_bytes_sync(dirid, filename)
    }
    fn try_getattr_sync(&self, id: fileid3) -> Option<Result<fattr3, nfsstat3>> { Some(self.refresh_stat_sync(id)) }
    fn try_lookup_sync(&self, dirid: fileid3, filename: &[u8]) -> Option<LookupAttrResult> { Some(self.lookup_bytes_sync(dirid, filename)) }
    fn try_read_into_sync(&self, id: fileid3, offset: u64, count: u32, dst: &mut Vec<u8>) -> Option<ReadIntoResult> { Some(self.read_into_cached(id, offset, count, dst)) }
    fn try_write_with_wcc_sync(&self, id: fileid3, offset: u64, data: &[u8], stable: stable_how) -> Option<Result<(pre_op_attr, fattr3, stable_how), nfsstat3>> { Some(self.write_with_wcc_cached(id, offset, data, stable)) }
    fn try_readdirplus_into_sync(&self, dirid: fileid3, cookie: u64, dircount: usize, maxcount: usize, xid: u32, out: &mut Vec<u8>) -> Option<Result<(), nfsstat3>> { Some(self.readdirplus_wire_into(dirid, cookie, dircount, maxcount, xid, out)) }

    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        self.refresh_stat_sync(id)
    }

    async fn setattr(&self, id: fileid3, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        let path = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.get_full_path(id)?
        };
        if matches!(setattr.size, set_size3::size(_)) {
            self.invalidate_fd(id);
        }
        path_setattr(&path, &setattr).await?;
        let meta = std::fs::symlink_metadata(&path).map_err(io_err_to_nfsstat)?;
        let fattr = { let mut map = self.store.write().unwrap_or_else(|e| e.into_inner()); map.update_file_meta(id, &meta, Instant::now()) };
        self.hot_attrs.put(id, fattr, self.meta_ttl);
        self.bump_dir_epoch();
        Ok(fattr)
    }

    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3> {
        let (bytes, eof, _) = self.read_at_cached(id, offset, count)?;
        Ok((bytes, eof))
    }

    async fn read_with_attr(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool, Option<fattr3>), nfsstat3> {
        self.read_at_cached(id, offset, count)
    }
    async fn read_into(&self, id: fileid3, offset: u64, count: u32, dst: &mut Vec<u8>) -> Result<(usize, bool, Option<fattr3>), nfsstat3> {
        self.read_into_cached(id, offset, count, dst)
    }

    async fn write(&self, id: fileid3, offset: u64, data: &[u8]) -> Result<fattr3, nfsstat3> {
        let (attr, _) = self.write_at_cached(id, offset, data, stable_how::FILE_SYNC)?;
        Ok(attr)
    }

    async fn write_with_stable(&self, id: fileid3, offset: u64, data: &[u8], stable: stable_how) -> Result<(fattr3, stable_how), nfsstat3> {
        self.write_at_cached(id, offset, data, stable)
    }
    async fn write_with_wcc(&self, id: fileid3, offset: u64, data: &[u8], stable: stable_how) -> Result<(pre_op_attr, fattr3, stable_how), nfsstat3> {
        self.write_with_wcc_cached(id, offset, data, stable)
    }

    async fn commit(&self, id: fileid3, _offset: u64, _count: u32) -> Result<fattr3, nfsstat3> {
        if let Some(cached) = self.fd_cache.get_existing(id) {
            cached.file.sync_data().map_err(io_err_to_nfsstat)?;
            let meta = cached.file.metadata().map_err(io_err_to_nfsstat)?;
            cached.reset_bump();
            let fattr = { let mut map = self.store.write().unwrap_or_else(|e| e.into_inner()); map.update_file_meta(id, &meta, Instant::now()) };
            self.hot_attrs.put(id, fattr, self.meta_ttl);
            self.bump_dir_epoch();
            return Ok(fattr);
        }
        let (rel, attr) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            let (_, a, _) = map.get_path_and_attr(id, self.meta_ttl)?;
            (map.get_rel_path(id)?, a)
        };
        if matches!(attr.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_ISDIR); }
        if !matches!(attr.ftype, ftype3::NF3REG) { return Err(nfsstat3::NFS3ERR_INVAL); }
        let file = dirfd_ops::open_file_at(self.root_fd.as_fd(), &rel, libc::O_RDONLY, 0)?;
        let _ = file.sync_data();
        self.refresh_stat_sync(id)
    }

    async fn create(&self, dirid: fileid3, filename: &filename3, setattr: sattr3) -> Result<(fileid3, fattr3), nfsstat3> {
        let os_name = validate_filename(filename)?;
        let (child_rel, child_full) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.child_rel_path(dirid, os_name)?
        };
        let mode = match setattr.mode { set_mode3::mode(m) => sanitize_mode(m, false), set_mode3::Void => 0o644 };
        let file = dirfd_ops::open_file_at(self.root_fd.as_fd(), &child_rel, libc::O_WRONLY | libc::O_CREAT, mode)?;
        file_setattr(&file, &setattr).await?;
        drop(file);
        let (fid, fattr) = self.register_created(dirid, child_rel, &child_full)?;
        if matches!(setattr.size, set_size3::size(_)) { self.invalidate_fd(fid); }
        Ok((fid, fattr))
    }

    async fn create_guarded(&self, dirid: fileid3, filename: &filename3, setattr: sattr3) -> Result<(fileid3, fattr3), nfsstat3> {
        let os_name = validate_filename(filename)?;
        let (child_rel, child_full) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.child_rel_path(dirid, os_name)?
        };
        let mode = match setattr.mode { set_mode3::mode(m) => sanitize_mode(m, false), set_mode3::Void => 0o644 };
        let file = dirfd_ops::open_file_at(self.root_fd.as_fd(), &child_rel, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, mode)?;
        file_setattr(&file, &setattr).await?;
        drop(file);
        self.register_created(dirid, child_rel, &child_full)
    }

    async fn create_exclusive(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        self.create_exclusive_sync(dirid, filename, [0u8; 8])
    }

    async fn create_exclusive_with_verf(&self, dirid: fileid3, filename: &filename3, verf: createverf3) -> Result<fileid3, nfsstat3> {
        self.create_exclusive_sync(dirid, filename, verf)
    }

    async fn link(&self, file_id: fileid3, dirid: fileid3, filename: &filename3) -> Result<fattr3, nfsstat3> {
        self.link_sync(file_id, dirid, filename)
    }

    async fn fsinfo(&self, root_fileid: fileid3) -> Result<fsinfo3, nfsstat3> {
        let dir_attr = self
            .getattr(root_fileid)
            .await
            .map(post_op_attr::attributes)
            .unwrap_or(post_op_attr::Void);
        Ok(fsinfo3 {
            obj_attributes: dir_attr,
            rtmax: 1024 * 1024,
            rtpref: 1024 * 1024,
            rtmult: 1024 * 1024,
            wtmax: 1024 * 1024,
            wtpref: 1024 * 1024,
            wtmult: 1024 * 1024,
            dtpref: 1024 * 1024,
            maxfilesize: 128 * 1024 * 1024 * 1024,
            time_delta: nfstime3 { seconds: 0, nseconds: 1_000_000 },
            properties: FSF_LINK | FSF_SYMLINK | FSF_HOMOGENEOUS | FSF_CANSETTIME,
        })
    }

    #[allow(clippy::unnecessary_cast)]
    async fn fsstat(&self, root_fileid: fileid3) -> Result<fsstat3, nfsstat3> {
        let attr = self.getattr(root_fileid).await?;
        let st = dirfd_ops::statvfs_fd(&self.root_fd)?;
        let unit = if st.f_frsize > 0 { st.f_frsize as u64 } else { (st.f_bsize as u64).max(1) };
        Ok(fsstat3 {
            obj_attributes: post_op_attr::attributes(attr),
            tbytes: (st.f_blocks as u64).saturating_mul(unit),
            fbytes: (st.f_bfree as u64).saturating_mul(unit),
            abytes: (st.f_bavail as u64).saturating_mul(unit),
            tfiles: st.f_files as u64,
            ffiles: st.f_ffree as u64,
            afiles: st.f_favail as u64,
            invarsec: 0,
        })
    }

    async fn mkdir(&self, dirid: fileid3, dirname: &filename3) -> Result<(fileid3, fattr3), nfsstat3> {
        self.mkdir_with_attr(dirid, dirname, sattr3::default()).await
    }

    async fn mkdir_with_attr(&self, dirid: fileid3, dirname: &filename3, attr: sattr3) -> Result<(fileid3, fattr3), nfsstat3> {
        let os_name = validate_filename(dirname)?;
        let (child_rel, child_full) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.child_rel_path(dirid, os_name)?
        };
        let mode = match attr.mode { set_mode3::mode(m) => sanitize_mode(m, true), set_mode3::Void => 0o755 };
        dirfd_ops::mkdirat_mode(self.root_fd.as_fd(), &child_rel, mode)?;
        let dir_attr = sattr3 { size: set_size3::Void, ..attr };
        path_setattr(&child_full, &dir_attr).await?;
        self.register_created(dirid, child_rel, &child_full)
    }

    async fn remove(&self, dirid: fileid3, filename: &filename3) -> Result<(), nfsstat3> {
        self.unlink_sync(dirid, filename, false)
    }

    async fn rmdir(&self, dirid: fileid3, dirname: &filename3) -> Result<(), nfsstat3> {
        self.unlink_sync(dirid, dirname, true)
    }

    async fn rename(
        &self,
        from_dirid: fileid3,
        from_filename: &filename3,
        to_dirid: fileid3,
        to_filename: &filename3,
    ) -> Result<(), nfsstat3> {
        let from_os = validate_filename(from_filename)?;
        let to_os = validate_filename(to_filename)?;
        let ((from_rel, _), (to_rel, _)) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            (
                map.child_rel_path(from_dirid, from_os)?,
                map.child_rel_path(to_dirid, to_os)?,
            )
        };
        dirfd_ops::renameat_confined(self.root_fd.as_fd(), &from_rel, &to_rel)?;
        let invalidated = {
            let mut map = self.store.write().unwrap_or_else(|e| e.into_inner());
            map.apply_rename(from_dirid, &from_rel, to_dirid, &to_rel)
        };
        self.refresh_parent_dir_meta(from_dirid);
        if to_dirid != from_dirid { self.refresh_parent_dir_meta(to_dirid); }
        self.hot_attrs.invalidate_many(&invalidated);
        self.invalidate_fds(&invalidated);
        Ok(())
    }

    async fn readdir(&self, dirid: fileid3, start_after: fileid3, max_entries: usize) -> Result<ReadDirResult, nfsstat3> {
        self.readdir_cached(dirid, start_after, max_entries)
    }
    async fn readdirplus_into(&self, dirid: fileid3, cookie: u64, dircount: usize, maxcount: usize, xid: u32, out: &mut Vec<u8>) -> Option<Result<(), nfsstat3>> {
        Some(self.readdirplus_wire_into(dirid, cookie, dircount, maxcount, xid, out))
    }

    async fn symlink(
        &self,
        dirid: fileid3,
        linkname: &filename3,
        symlink: &nfspath3,
        _attr: &sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let os_name = validate_filename(linkname)?;
        let (child_rel, child_full) = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.child_rel_path(dirid, os_name)?
        };
        dirfd_ops::symlinkat_confined(self.root_fd.as_fd(), symlink, &child_rel)?;
        self.register_created(dirid, child_rel, &child_full)
    }

    async fn readlink(&self, id: fileid3) -> Result<nfspath3, nfsstat3> {
        let rel = {
            let map = self.store.read().unwrap_or_else(|e| e.into_inner());
            map.get_rel_path(id)?
        };
        Ok(dirfd_ops::readlinkat_confined(self.root_fd.as_fd(), &rel)?.into())
    }
}
