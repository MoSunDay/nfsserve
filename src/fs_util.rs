use std::fs::{FileTimes, Metadata, Permissions};
#[cfg(unix)]
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tracing::debug;

use crate::nfs::*;

/// Compares if file metadata has changed in a significant way (including sub-second mtime).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn metadata_differ(lhs: &Metadata, rhs: &Metadata) -> bool {
    lhs.ino() != rhs.ino()
        || lhs.mtime() != rhs.mtime()
        || lhs.mtime_nsec() != rhs.mtime_nsec()
        || lhs.len() != rhs.len()
        || lhs.file_type() != rhs.file_type()
}

pub fn fattr3_differ(lhs: &fattr3, rhs: &fattr3) -> bool {
    lhs.fileid != rhs.fileid
        || lhs.mtime.seconds != rhs.mtime.seconds
        || lhs.mtime.nseconds != rhs.mtime.nseconds
        || lhs.size != rhs.size
        || lhs.ftype as u32 != rhs.ftype as u32
}

/// `path.exists()` traverses symlinks, which can deadlock on recursive symlinks.
pub fn exists_no_traverse(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

/// Strips SUID (`0o4000`) and SGID (`0o2000`) privilege-escalation bits from untrusted NFS modes.
/// Directories may retain the sticky bit (`0o1777`); regular files are restricted to `0o0777`.
#[inline]
pub fn sanitize_mode(mode: u32, is_dir: bool) -> u32 {
    if is_dir {
        mode & 0o1777
    } else {
        mode & 0o0777
    }
}

#[inline]
fn nfstime_to_system_time(t: nfstime3) -> SystemTime {
    UNIX_EPOCH + Duration::new(t.seconds as u64, t.nseconds.min(999_999_999))
}

fn build_file_times(setattr: &sattr3) -> Option<FileTimes> {
    let mut times = FileTimes::new();
    let mut changed = false;
    match setattr.atime {
        set_atime::SET_TO_SERVER_TIME => {
            times = times.set_accessed(SystemTime::now());
            changed = true;
        },
        set_atime::SET_TO_CLIENT_TIME(time) => {
            times = times.set_accessed(nfstime_to_system_time(time));
            changed = true;
        },
        set_atime::DONT_CHANGE => {},
    }
    match setattr.mtime {
        set_mtime::SET_TO_SERVER_TIME => {
            times = times.set_modified(SystemTime::now());
            changed = true;
        },
        set_mtime::SET_TO_CLIENT_TIME(time) => {
            times = times.set_modified(nfstime_to_system_time(time));
            changed = true;
        },
        set_mtime::DONT_CHANGE => {},
    }
    if changed { Some(times) } else { None }
}

/// Converts fs Metadata to NFS `fattr3`.
pub fn metadata_to_fattr3(fid: fileid3, meta: &Metadata) -> fattr3 {
    let size = meta.size();
    let file_mode = meta.mode() & 0o7777;
    let ft = meta.file_type();
    let ftype = if ft.is_file() {
        ftype3::NF3REG
    } else if ft.is_dir() {
        ftype3::NF3DIR
    } else if ft.is_symlink() {
        ftype3::NF3LNK
    } else if ft.is_fifo() {
        ftype3::NF3FIFO
    } else if ft.is_socket() {
        ftype3::NF3SOCK
    } else if ft.is_char_device() {
        ftype3::NF3CHR
    } else if ft.is_block_device() {
        ftype3::NF3BLK
    } else {
        ftype3::NF3REG
    };
    let blocks_bytes = meta.blocks().saturating_mul(512);
    let used = if blocks_bytes > 0 { blocks_bytes } else { size };
    let nlink = (meta.nlink() as u32).max(1);
    fattr3 {
        ftype,
        mode: file_mode,
        nlink,
        uid: meta.uid(),
        gid: meta.gid(),
        size,
        used,
        rdev: specdata3::default(),
        fsid: 0,
        fileid: fid,
        atime: nfstime3 {
            seconds: meta.atime().max(0) as u32,
            nseconds: meta.atime_nsec().max(0) as u32,
        },
        mtime: nfstime3 {
            seconds: meta.mtime().max(0) as u32,
            nseconds: meta.mtime_nsec().max(0) as u32,
        },
        ctime: nfstime3 {
            seconds: meta.ctime().max(0) as u32,
            nseconds: meta.ctime_nsec().max(0) as u32,
        },
    }
}

#[cfg(unix)]
pub const O_NOFOLLOW_FLAG: i32 = libc::O_NOFOLLOW;
#[cfg(not(unix))]
pub const O_NOFOLLOW_FLAG: i32 = 0;

#[cfg(unix)]
pub const O_NONBLOCK_FLAG: i32 = libc::O_NONBLOCK;
#[cfg(not(unix))]
pub const O_NONBLOCK_FLAG: i32 = 0;

#[cfg(unix)]
pub const ELOOP_ERRNO: i32 = libc::ELOOP;

fn io_err_to_nfsstat_meta(e: std::io::Error) -> nfsstat3 {
    #[cfg(unix)]
    if e.raw_os_error() == Some(ELOOP_ERRNO) {
        return nfsstat3::NFS3ERR_INVAL;
    }
    match e.kind() {
        std::io::ErrorKind::NotFound => nfsstat3::NFS3ERR_NOENT,
        std::io::ErrorKind::PermissionDenied => nfsstat3::NFS3ERR_ACCES,
        std::io::ErrorKind::IsADirectory => nfsstat3::NFS3ERR_ISDIR,
        std::io::ErrorKind::NotADirectory => nfsstat3::NFS3ERR_NOTDIR,
        std::io::ErrorKind::InvalidInput => nfsstat3::NFS3ERR_INVAL,
        _ => nfsstat3::NFS3ERR_IO,
    }
}

/// Opens a regular file or directory without following symlinks (`O_NOFOLLOW`)
/// and without blocking on FIFOs/devices (`O_NONBLOCK`).
fn open_nofollow_for_meta(path: &Path) -> Result<(std::fs::File, bool), nfsstat3> {
    let flags = O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG;
    let mut rw = std::fs::OpenOptions::new();
    rw.write(true);
    #[cfg(unix)]
    rw.custom_flags(flags);
    let file = match rw.open(path) {
        Ok(f) => f,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound) => return Err(nfsstat3::NFS3ERR_NOENT),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(ELOOP_ERRNO) => return Err(nfsstat3::NFS3ERR_INVAL),
        Err(_) => {
            let mut ro = std::fs::OpenOptions::new();
            ro.read(true);
            #[cfg(unix)]
            ro.custom_flags(flags);
            ro.open(path).map_err(io_err_to_nfsstat_meta)?
        },
    };
    let md = file.metadata().map_err(io_err_to_nfsstat_meta)?;
    if !(md.is_file() || md.is_dir()) {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    Ok((file, md.is_dir()))
}

/// Set attributes of a path without ever following symlinks or blocking on FIFOs (`O_NOFOLLOW | O_NONBLOCK`).
pub async fn path_setattr(path: &Path, setattr: &sattr3) -> Result<(), nfsstat3> {
    let meta = tokio::fs::symlink_metadata(path)
        .await
        .map_err(io_err_to_nfsstat_meta)?;
    if meta.file_type().is_symlink() {
        if matches!(setattr.size, set_size3::size(_)) {
            return Err(nfsstat3::NFS3ERR_INVAL);
        }
        return Ok(());
    }
    if meta.is_dir() && matches!(setattr.size, set_size3::size(_)) {
        return Err(nfsstat3::NFS3ERR_ISDIR);
    }
    if !(meta.is_file() || meta.is_dir()) {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    if let set_size3::size(size3) = setattr.size {
        if size3 > i64::MAX as u64 {
            return Err(nfsstat3::NFS3ERR_FBIG);
        }
    }
    let times = build_file_times(setattr);
    let req_mode = match setattr.mode {
        set_mode3::mode(m) => Some(m),
        set_mode3::Void => None,
    };
    let req_size = match setattr.size {
        set_size3::size(s) => Some(s),
        set_size3::Void => None,
    };
    if let set_uid3::uid(_) = setattr.uid {
        debug!("Set uid not implemented");
    }
    if let set_gid3::gid(_) = setattr.gid {
        debug!("Set gid not implemented");
    }
    if times.is_some() || req_mode.is_some() || req_size.is_some() {
        let path_owned = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), nfsstat3> {
            if let Some(size3) = req_size {
                let mut opts = std::fs::OpenOptions::new();
                opts.read(true).write(true).truncate(false);
                #[cfg(unix)]
                opts.custom_flags(O_NOFOLLOW_FLAG | O_NONBLOCK_FLAG);
                let file = match opts.open(&path_owned) {
                    Ok(f) => f,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::PermissionDenied
                            && req_mode.is_some_and(|m| (sanitize_mode(m, false) & 0o200) != 0) =>
                    {
                        let (ro, is_dir) = open_nofollow_for_meta(&path_owned)?;
                        if is_dir {
                            return Err(nfsstat3::NFS3ERR_ISDIR);
                        }
                        let safe = sanitize_mode(req_mode.unwrap(), false);
                        ro.set_permissions(Permissions::from_mode(safe))
                            .map_err(io_err_to_nfsstat_meta)?;
                        drop(ro);
                        opts.open(&path_owned).map_err(io_err_to_nfsstat_meta)?
                    },
                    Err(e) => return Err(io_err_to_nfsstat_meta(e)),
                };
                let md = file.metadata().map_err(io_err_to_nfsstat_meta)?;
                if md.is_dir() {
                    return Err(nfsstat3::NFS3ERR_ISDIR);
                }
                if !md.is_file() {
                    return Err(nfsstat3::NFS3ERR_INVAL);
                }
                let drop_write = req_mode.is_some_and(|m| (sanitize_mode(m, false) & 0o200) == 0);
                if drop_write {
                    debug!(" -- set size {:?} {:?} before dropping write mode", path_owned, size3);
                    file.set_len(size3).map_err(io_err_to_nfsstat_meta)?;
                    if let Some(t) = times {
                        file.set_times(t).map_err(io_err_to_nfsstat_meta)?;
                    }
                    if let Some(m) = req_mode {
                        let safe = sanitize_mode(m, false);
                        file.set_permissions(Permissions::from_mode(safe))
                            .map_err(io_err_to_nfsstat_meta)?;
                    }
                } else {
                    if let Some(m) = req_mode {
                        let safe = sanitize_mode(m, false);
                        file.set_permissions(Permissions::from_mode(safe))
                            .map_err(io_err_to_nfsstat_meta)?;
                    }
                    debug!(" -- set size {:?} {:?}", path_owned, size3);
                    file.set_len(size3).map_err(io_err_to_nfsstat_meta)?;
                    if let Some(t) = times {
                        file.set_times(t).map_err(io_err_to_nfsstat_meta)?;
                    }
                }
                return Ok(());
            }
            let (file, is_dir) = open_nofollow_for_meta(&path_owned)?;
            if let Some(m) = req_mode {
                let safe = sanitize_mode(m, is_dir);
                debug!(" -- fchmod {:?} {:o} (sanitized {:o})", path_owned, m, safe);
                file.set_permissions(Permissions::from_mode(safe))
                    .map_err(io_err_to_nfsstat_meta)?;
            }
            if let Some(t) = times {
                file.set_times(t).map_err(io_err_to_nfsstat_meta)?;
            }
            Ok(())
        })
        .await
        .map_err(|_| nfsstat3::NFS3ERR_IO)??;
    }
    Ok(())
}

/// Set attributes of an already-opened file (strips SUID/SGID via `sanitize_mode`).
pub async fn file_setattr(file: &std::fs::File, setattr: &sattr3) -> Result<(), nfsstat3> {
    if let set_size3::size(size3) = setattr.size {
        if size3 > i64::MAX as u64 {
            return Err(nfsstat3::NFS3ERR_FBIG);
        }
    }
    if let Some(times) = build_file_times(setattr) {
        file.set_times(times).map_err(io_err_to_nfsstat_meta)?;
    }
    if let set_mode3::mode(mode) = setattr.mode {
        let is_dir = file.metadata().map(|md| md.is_dir()).unwrap_or(false);
        let safe = sanitize_mode(mode, is_dir);
        debug!(" -- set permissions {:o} (sanitized {:o})", mode, safe);
        file.set_permissions(Permissions::from_mode(safe))
            .map_err(io_err_to_nfsstat_meta)?;
    }
    if let set_size3::size(size3) = setattr.size {
        debug!(" -- set size {:?}", size3);
        file.set_len(size3).map_err(io_err_to_nfsstat_meta)?;
    }
    Ok(())
}
