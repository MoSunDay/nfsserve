use std::sync::OnceLock;
use std::time::SystemTime;

use async_trait::async_trait;

use crate::nfs;
use crate::nfs::*;

#[derive(Default, Debug)]
pub struct DirEntrySimple {
    pub fileid: fileid3,
    pub name: filename3,
}

#[derive(Default, Debug)]
pub struct ReadDirSimpleResult {
    pub entries: Vec<DirEntrySimple>,
    pub end: bool,
}

#[derive(Default, Debug, Clone)]
pub struct DirEntry {
    pub fileid: fileid3,
    pub name: filename3,
    pub attr: fattr3,
}

#[derive(Default, Debug)]
pub struct ReadDirResult {
    pub entries: Vec<DirEntry>,
    pub end: bool,
}

impl ReadDirSimpleResult {
    fn from_readdir_result(result: &ReadDirResult) -> ReadDirSimpleResult {
        let entries: Vec<DirEntrySimple> = result
            .entries
            .iter()
            .map(|e| DirEntrySimple {
                fileid: e.fileid,
                name: e.name.clone(),
            })
            .collect();
        ReadDirSimpleResult {
            entries,
            end: result.end,
        }
    }
}

static FH_SECRET_KEY: OnceLock<(u64, u64)> = OnceLock::new();
static WRITE_VERF: OnceLock<[u8; 8]> = OnceLock::new();

fn read_urandom_bytes<const N: usize>() -> Option<[u8; N]> {
    let mut f = std::fs::File::open("/dev/urandom").ok()?;
    let mut buf = [0u8; N];
    std::io::Read::read_exact(&mut f, &mut buf).ok()?;
    Some(buf)
}

fn fallback_entropy_u64(salt: u64) -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = RandomState::new().build_hasher();
    h.write_u64(salt);
    h.write_u128(
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1),
    );
    h.write_u32(std::process::id());
    h.finish().max(1)
}

#[inline]
fn fh_secret_key() -> (u64, u64) {
    *FH_SECRET_KEY.get_or_init(|| {
        if let Some(b) = read_urandom_bytes::<16>() {
            let k0 = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let k1 = u64::from_le_bytes(b[8..16].try_into().unwrap());
            if (k0 | k1) != 0 {
                return (k0, k1);
            }
        }
        (fallback_entropy_u64(0x4648_5F4B_4559_3031), fallback_entropy_u64(0x4648_5F4B_4559_3032))
    })
}

#[inline]
fn write_verf_bytes() -> [u8; 8] {
    *WRITE_VERF.get_or_init(|| {
        if let Some(b) = read_urandom_bytes::<8>() {
            if b != [0u8; 8] {
                return b;
            }
        }
        fallback_entropy_u64(0x5752_4954_455F_5646).to_le_bytes()
    })
}

#[inline(always)]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13) ^ *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16) ^ *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21) ^ *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17) ^ *v2;
    *v2 = v2.rotate_left(32);
}

/// Keyed SipHash-2-4 MAC over an 8-byte `fileid` (128-bit secret key -> 64-bit tag).
#[inline]
pub fn default_fh_tag(id: fileid3) -> u64 {
    let (k0, k1) = fh_secret_key();
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;
    v3 ^= id;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= id;
    let b = 8u64 << 56;
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

/// Zero-allocation 16-byte default filehandle encoder (`[mac_tag_le(8B) || fileid_le(8B)]`).
#[inline]
pub fn default_encode_fh_bytes(id: fileid3, out: &mut [u8; 16]) {
    out[0..8].copy_from_slice(&default_fh_tag(id).to_le_bytes());
    out[8..16].copy_from_slice(&id.to_le_bytes());
}

/// Zero-allocation XDR-encoded `nfs_fh3` writer (`[len=16(4B) || mac_tag_le(8B) || fileid_le(8B)]`).
#[inline]
pub fn default_write_xdr_fh(id: fileid3, out: &mut Vec<u8>) {
    let mut buf = [0u8; 20];
    buf[0..4].copy_from_slice(&16u32.to_be_bytes());
    buf[4..12].copy_from_slice(&default_fh_tag(id).to_le_bytes());
    buf[12..20].copy_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&buf);
}

/// What capabilities are supported
pub enum VFSCapabilities {
    ReadOnly,
    ReadWrite,
}

/// The basic API to implement to provide an NFS file system.
///
/// The 0 fileid is reserved and should not be used.
#[async_trait]
pub trait NFSFileSystem: Sync {
    /// Returns the set of capabilities supported
    fn capabilities(&self) -> VFSCapabilities;
    /// Returns the ID of the root directory "/"
    fn root_dir(&self) -> fileid3;
    /// Look up the id of a path in a directory
    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3>;

    /// Fast-path lookup returning (child_id, child_attr, dir_attr).
    /// Implementations may override to avoid redundant lock/stat roundtrips.
    async fn lookup_with_attr(
        &self,
        dirid: fileid3,
        filename: &filename3,
    ) -> Result<(fileid3, Option<fattr3>, Option<fattr3>), nfsstat3> {
        let dir_attr = self.getattr(dirid).await.ok();
        let fid = self.lookup(dirid, filename).await?;
        let obj_attr = self.getattr(fid).await.ok();
        Ok((fid, obj_attr, dir_attr))
    }

    /// Zero-allocation slice variant of `lookup_with_attr`.
    async fn lookup_bytes_with_attr(
        &self,
        dirid: fileid3,
        filename: &[u8],
    ) -> Result<(fileid3, Option<fattr3>, Option<fattr3>), nfsstat3> {
        let name: filename3 = filename.into();
        self.lookup_with_attr(dirid, &name).await
    }

    /// Returns the attributes of an id.
    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3>;

    /// Sets the attributes of an id.
    async fn setattr(&self, id: fileid3, setattr: sattr3) -> Result<fattr3, nfsstat3>;

    /// Reads the contents of a file returning (bytes, EOF).
    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3>;

    /// Fast-path read returning (bytes, EOF, post_op_attr).
    async fn read_with_attr(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
    ) -> Result<(Vec<u8>, bool, Option<fattr3>), nfsstat3> {
        let (bytes, eof) = self.read(id, offset, count).await?;
        let attr = self.getattr(id).await.ok();
        Ok((bytes, eof, attr))
    }

    /// Zero-copy read directly appending into `dst`. Defaults to `read_with_attr()`.
    async fn read_into(
        &self,
        id: fileid3,
        offset: u64,
        count: u32,
        dst: &mut Vec<u8>,
    ) -> Result<(usize, bool, Option<fattr3>), nfsstat3> {
        let (bytes, eof, attr) = self.read_with_attr(id, offset, count).await?;
        let n = bytes.len();
        dst.extend_from_slice(&bytes);
        Ok((n, eof, attr))
    }

    /// Writes the contents of a file returning post-write attributes.
    async fn write(&self, id: fileid3, offset: u64, data: &[u8]) -> Result<fattr3, nfsstat3>;

    /// Writes with explicit NFSv3 stability mode (`UNSTABLE`, `DATA_SYNC`, `FILE_SYNC`).
    /// Returns `(post_attr, committed_how)`. Defaults to calling `write()` as `FILE_SYNC`.
    async fn write_with_stable(
        &self,
        id: fileid3,
        offset: u64,
        data: &[u8],
        _stable: nfs::stable_how,
    ) -> Result<(fattr3, nfs::stable_how), nfsstat3> {
        let attr = self.write(id, offset, data).await?;
        Ok((attr, nfs::stable_how::FILE_SYNC))
    }

    /// Flushes any previously `UNSTABLE` writes to stable storage (RFC 1813 COMMIT).
    async fn commit(&self, id: fileid3, _offset: u64, _count: u32) -> Result<fattr3, nfsstat3> {
        self.getattr(id).await
    }

    /// Creates a file with the following attributes.
    async fn create(&self, dirid: fileid3, filename: &filename3, attr: sattr3) -> Result<(fileid3, fattr3), nfsstat3>;

    /// Atomically creates a file only if it does not exist (CREATE GUARDED).
    async fn create_guarded(
        &self,
        dirid: fileid3,
        filename: &filename3,
        attr: sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        if self.lookup(dirid, filename).await.is_ok() {
            return Err(nfsstat3::NFS3ERR_EXIST);
        }
        self.create(dirid, filename, attr).await
    }

    /// Creates a file if it does not already exist.
    async fn create_exclusive(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3>;

    /// EXCLUSIVE create with 8-byte RFC 1813 `createverf3` replay verifier support.
    async fn create_exclusive_with_verf(
        &self,
        dirid: fileid3,
        filename: &filename3,
        _verf: createverf3,
    ) -> Result<fileid3, nfsstat3> {
        self.create_exclusive(dirid, filename).await
    }

    /// Creates a hard link `filename` inside `dirid` pointing to `file_id`.
    async fn link(
        &self,
        _file_id: fileid3,
        _dirid: fileid3,
        _filename: &filename3,
    ) -> Result<fattr3, nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }

    /// Combined pre-op getattr + write_with_stable to cut lock acquisitions in half.
    async fn write_with_wcc(
        &self,
        id: fileid3,
        offset: u64,
        data: &[u8],
        stable: stable_how,
    ) -> Result<(pre_op_attr, fattr3, stable_how), nfsstat3> {
        let pre = match self.getattr(id).await {
            Ok(v) => pre_op_attr::attributes(wcc_attr {
                size: v.size,
                mtime: v.mtime,
                ctime: v.ctime,
            }),
            Err(_) => pre_op_attr::Void,
        };
        let (after, committed) = self.write_with_stable(id, offset, data, stable).await?;
        Ok((pre, after, committed))
    }

    /// Optional zero-copy wire-encoded READDIRPLUS fast path.
    /// Returns `Some(Ok(()))` if the complete reply (including RPC success header) was written,
    /// `Some(Err(stat))` for an NFS error, or `None` to fall back to `readdir`.
    async fn readdirplus_into(
        &self,
        _dirid: fileid3,
        _cookie: u64,
        _dircount: usize,
        _maxcount: usize,
        _xid: u32,
        _out: &mut Vec<u8>,
    ) -> Option<Result<(), nfsstat3>> {
        None
    }

    /// Makes a directory.
    async fn mkdir(&self, dirid: fileid3, dirname: &filename3) -> Result<(fileid3, fattr3), nfsstat3>;

    /// Makes a directory applying requested `sattr3` attributes.
    async fn mkdir_with_attr(
        &self,
        dirid: fileid3,
        dirname: &filename3,
        attr: sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3> {
        let (fid, fattr) = self.mkdir(dirid, dirname).await?;
        let has_attrs = !matches!(attr.mode, set_mode3::Void)
            || !matches!(attr.uid, set_uid3::Void)
            || !matches!(attr.gid, set_gid3::Void)
            || !matches!(attr.atime, set_atime::DONT_CHANGE)
            || !matches!(attr.mtime, set_mtime::DONT_CHANGE);
        if has_attrs {
            if let Ok(updated) = self.setattr(fid, attr).await {
                return Ok((fid, updated));
            }
        }
        Ok((fid, fattr))
    }

    /// Removes a file (or directory for legacy backends).
    async fn remove(&self, dirid: fileid3, filename: &filename3) -> Result<(), nfsstat3>;

    /// Removes a directory (NFSPROC3_RMDIR). Defaults to `remove()`.
    async fn rmdir(&self, dirid: fileid3, dirname: &filename3) -> Result<(), nfsstat3> {
        self.remove(dirid, dirname).await
    }

    /// Renames a file or directory.
    async fn rename(
        &self,
        from_dirid: fileid3,
        from_filename: &filename3,
        to_dirid: fileid3,
        to_filename: &filename3,
    ) -> Result<(), nfsstat3>;

    /// Returns the contents of a directory with pagination.
    async fn readdir(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        max_entries: usize,
    ) -> Result<ReadDirResult, nfsstat3>;

    /// Simple version of readdir starting from the beginning (kept for backwards compatibility).
    async fn readdir_simple(&self, dirid: fileid3, count: usize) -> Result<ReadDirSimpleResult, nfsstat3> {
        self.readdir_simple_from(dirid, 0, count).await
    }

    /// Paginated simple readdir used by NFSPROC3_READDIR.
    async fn readdir_simple_from(
        &self,
        dirid: fileid3,
        start_after: fileid3,
        count: usize,
    ) -> Result<ReadDirSimpleResult, nfsstat3> {
        Ok(ReadDirSimpleResult::from_readdir_result(
            &self.readdir(dirid, start_after, count).await?,
        ))
    }

    /// Makes a symlink with the following attributes.
    async fn symlink(
        &self,
        dirid: fileid3,
        linkname: &filename3,
        symlink: &nfspath3,
        attr: &sattr3,
    ) -> Result<(fileid3, fattr3), nfsstat3>;

    /// Reads a symlink.
    async fn readlink(&self, id: fileid3) -> Result<nfspath3, nfsstat3>;

    /// Get static file system information.
    async fn fsinfo(&self, root_fileid: fileid3) -> Result<fsinfo3, nfsstat3> {
        let dir_attr: nfs::post_op_attr = match self.getattr(root_fileid).await {
            Ok(v) => nfs::post_op_attr::attributes(v),
            Err(_) => nfs::post_op_attr::Void,
        };

        let res = fsinfo3 {
            obj_attributes: dir_attr,
            rtmax: 1024 * 1024,
            rtpref: 1024 * 1024,
            rtmult: 1024 * 1024,
            wtmax: 1024 * 1024,
            wtpref: 1024 * 1024,
            wtmult: 1024 * 1024,
            dtpref: 1024 * 1024,
            maxfilesize: 128 * 1024 * 1024 * 1024,
            time_delta: nfs::nfstime3 {
                seconds: 0,
                nseconds: 1_000_000,
            },
            properties: nfs::FSF_SYMLINK | nfs::FSF_HOMOGENEOUS | nfs::FSF_CANSETTIME,
        };
        Ok(res)
    }

    /// Returns dynamic filesystem statistics (invarsec=0 for ReadWrite per RFC 1813).
    async fn fsstat(&self, root_fileid: fileid3) -> Result<fsstat3, nfsstat3> {
        let attr = self.getattr(root_fileid).await?;
        let invarsec = match self.capabilities() {
            VFSCapabilities::ReadOnly => u32::MAX,
            VFSCapabilities::ReadWrite => 0,
        };
        Ok(fsstat3 {
            obj_attributes: nfs::post_op_attr::attributes(attr),
            tbytes: 1024 * 1024 * 1024 * 1024,
            fbytes: 1024 * 1024 * 1024 * 1024,
            abytes: 1024 * 1024 * 1024 * 1024,
            tfiles: 1024 * 1024 * 1024,
            ffiles: 1024 * 1024 * 1024,
            afiles: 1024 * 1024 * 1024,
            invarsec,
        })
    }

    /// Converts the fileid to an opaque NFS file handle.
    fn id_to_fh(&self, id: fileid3) -> nfs_fh3 {
        let mut buf = [0u8; 16];
        default_encode_fh_bytes(id, &mut buf);
        nfs_fh3 { data: buf.to_vec() }
    }

    /// Writes the opaque NFS file handle bytes directly into a reusable buffer.
    fn id_to_fh_into(&self, id: fileid3, out: &mut Vec<u8>) {
        let fh = self.id_to_fh(id);
        out.clear();
        out.extend_from_slice(&fh.data);
    }

    /// Appends the XDR-encoded `nfs_fh3` directly into `out` without allocating a temporary `Vec`.
    fn write_xdr_fh(&self, id: fileid3, out: &mut Vec<u8>) {
        let fh = self.id_to_fh(id);
        let _ = crate::xdr::XDR::serialize(&fh, out);
    }

    /// Converts an opaque NFS file handle to a fileid.
    fn fh_to_id(&self, id: &nfs_fh3) -> Result<fileid3, nfsstat3> {
        default_fh_bytes_to_id(&id.data)
    }

    /// Zero-allocation slice variant of `fh_to_id`.
    /// Default delegates to `fh_to_id` to preserve custom overrides; built-in VFSes override directly.
    fn fh_bytes_to_id(&self, fh_bytes: &[u8]) -> Result<fileid3, nfsstat3> {
        self.fh_to_id(&nfs_fh3 { data: fh_bytes.to_vec() })
    }

    /// Converts a complete path to a fileid by walking directory components.
    async fn path_to_id(&self, path: &[u8]) -> Result<fileid3, nfsstat3> {
        let splits = path.split(|&r| r == b'/');
        let mut fid = self.root_dir();
        for component in splits {
            if component.is_empty() || component == b"." {
                continue;
            }
            if component == b".." || component.contains(&0) {
                return Err(nfsstat3::NFS3ERR_INVAL);
            }
            fid = self.lookup(fid, &component.into()).await?;
        }
        Ok(fid)
    }

    fn serverid(&self) -> cookieverf3 {
        write_verf_bytes()
    }

    /// Optional zero-`Box<dyn Future>` synchronous `GETATTR` fast path.
    fn try_getattr_sync(&self, _id: fileid3) -> Option<Result<fattr3, nfsstat3>> {
        None
    }

    /// Optional zero-`Box<dyn Future>` synchronous `LOOKUP` fast path.
    fn try_lookup_sync(&self, _dirid: fileid3, _filename: &[u8]) -> Option<LookupAttrResult> {
        None
    }

    /// Optional zero-`Box<dyn Future>` synchronous `READ` fast path writing directly into `dst`.
    fn try_read_into_sync(&self, _id: fileid3, _offset: u64, _count: u32, _dst: &mut Vec<u8>) -> Option<ReadIntoResult> {
        None
    }

    /// Optional zero-`Box<dyn Future>` synchronous `WRITE` + WCC fast path.
    fn try_write_with_wcc_sync(
        &self,
        _id: fileid3,
        _offset: u64,
        _data: &[u8],
        _stable: stable_how,
    ) -> Option<Result<(pre_op_attr, fattr3, stable_how), nfsstat3>> {
        None
    }

    /// Optional zero-`Box<dyn Future>` synchronous `READDIRPLUS` wire-copy fast path.
    fn try_readdirplus_into_sync(
        &self,
        _dirid: fileid3,
        _cookie: u64,
        _dircount: usize,
        _maxcount: usize,
        _xid: u32,
        _out: &mut Vec<u8>,
    ) -> Option<Result<(), nfsstat3>> {
        None
    }
}

/// Default zero-allocation 16-byte keyed-MAC filehandle decoder matching `NFSFileSystem::id_to_fh`.
/// Uses constant-time tag comparison and a single unified error (`NFS3ERR_STALE`) to eliminate
/// binary-search oracles and arbitrary `fileid` forgery.
#[inline]
pub fn default_fh_bytes_to_id(fh_bytes: &[u8]) -> Result<fileid3, nfsstat3> {
    if fh_bytes.len() != 16 {
        return Err(nfsstat3::NFS3ERR_BADHANDLE);
    }
    let tag = u64::from_le_bytes(fh_bytes[0..8].try_into().unwrap());
    let fileid = u64::from_le_bytes(fh_bytes[8..16].try_into().unwrap());
    if fileid == 0 {
        return Err(nfsstat3::NFS3ERR_BADHANDLE);
    }
    let expected = default_fh_tag(fileid);
    if std::hint::black_box(tag ^ expected) != 0 {
        return Err(nfsstat3::NFS3ERR_STALE);
    }
    Ok(fileid)
}

/// Return type alias for synchronous `LOOKUP` fast path.
pub type LookupAttrResult = Result<(fileid3, Option<fattr3>, Option<fattr3>), nfsstat3>;
/// Return type alias for synchronous `READ` fast path.
pub type ReadIntoResult = Result<(usize, bool, Option<fattr3>), nfsstat3>;
