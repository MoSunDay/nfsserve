use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use super::fd_cache::io_err_to_nfsstat;
use crate::nfs::nfsstat3;

const SYMLINK_PATH_MAX: usize = 4096;

enum DirHandle<'a> {
    Root(BorrowedFd<'a>),
    Sub(OwnedFd),
}

impl DirHandle<'_> {
    #[inline]
    fn raw(&self) -> libc::c_int {
        match self {
            DirHandle::Root(b) => b.as_raw_fd(),
            DirHandle::Sub(o) => o.as_raw_fd(),
        }
    }
}

fn os_to_cstring(bytes: &[u8]) -> Result<CString, nfsstat3> {
    CString::new(bytes).map_err(|_| nfsstat3::NFS3ERR_INVAL)
}

/// Opens and pins the MirrorFS export root directory FD (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`).
pub fn open_root_dirfd(root: &Path) -> io::Result<OwnedFd> {
    let c_root = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "root path contains NUL"))?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = unsafe { libc::open(c_root.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Walks `rel_dir` component-by-component from `root_fd` using `openat(..., O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
/// Eliminates ALL ancestor symlink-swap TOCTOU escape windows at the kernel level.
fn open_confined_dir<'a>(root_fd: BorrowedFd<'a>, rel_dir: &Path) -> Result<DirHandle<'a>, nfsstat3> {
    let mut cur = DirHandle::Root(root_fd);
    for comp in rel_dir.components() {
        let name = match comp {
            Component::Normal(s) => os_to_cstring(s.as_bytes())?,
            Component::CurDir => continue,
            _ => return Err(nfsstat3::NFS3ERR_INVAL),
        };
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let next_fd = unsafe { libc::openat(cur.raw(), name.as_ptr(), flags) };
        if next_fd < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                return Err(nfsstat3::NFS3ERR_ACCES);
            }
            return Err(io_err_to_nfsstat(err));
        }
        cur = DirHandle::Sub(unsafe { OwnedFd::from_raw_fd(next_fd) });
    }
    Ok(cur)
}

fn split_parent_and_name(rel: &Path) -> Result<(&Path, CString), nfsstat3> {
    let fname = rel.file_name().ok_or(nfsstat3::NFS3ERR_INVAL)?;
    let parent = rel.parent().unwrap_or_else(|| Path::new(""));
    Ok((parent, os_to_cstring(fname.as_bytes())?))
}

fn fstatat_nofollow(dirfd: libc::c_int, name: &CString) -> Result<libc::stat, nfsstat3> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let rc = unsafe { libc::fstatat(dirfd, name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(unsafe { st.assume_init() })
}

/// Opens a regular file inside `root_fd` via `openat(O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` and verifies `is_file()`.
pub fn open_file_at(root_fd: BorrowedFd<'_>, rel: &Path, flags: libc::c_int, mode: u32) -> Result<File, nfsstat3> {
    let (parent, name) = split_parent_and_name(rel)?;
    let dir = open_confined_dir(root_fd, parent)?;
    let full_flags = flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let fd = unsafe { libc::openat(dir.raw(), name.as_ptr(), full_flags, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let md = file.metadata().map_err(io_err_to_nfsstat)?;
    if md.is_dir() {
        return Err(nfsstat3::NFS3ERR_ISDIR);
    }
    if !md.is_file() {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    Ok(file)
}

/// Removes a file or directory atomically via `unlinkat` after verifying entry type with `fstatat(AT_SYMLINK_NOFOLLOW)`.
pub fn unlinkat_checked(root_fd: BorrowedFd<'_>, rel: &Path, expect_dir: bool) -> Result<(), nfsstat3> {
    let (parent, name) = split_parent_and_name(rel)?;
    let dir = open_confined_dir(root_fd, parent)?;
    let st = fstatat_nofollow(dir.raw(), &name)?;
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    if expect_dir && !is_dir {
        return Err(nfsstat3::NFS3ERR_NOTDIR);
    }
    if !expect_dir && is_dir {
        return Err(nfsstat3::NFS3ERR_ISDIR);
    }
    let flag = if expect_dir { libc::AT_REMOVEDIR } else { 0 };
    if unsafe { libc::unlinkat(dir.raw(), name.as_ptr(), flag) } != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a directory atomically via `mkdirat` with exact initial `mode`.
pub fn mkdirat_mode(root_fd: BorrowedFd<'_>, rel: &Path, mode: u32) -> Result<(), nfsstat3> {
    let (parent, name) = split_parent_and_name(rel)?;
    let dir = open_confined_dir(root_fd, parent)?;
    if unsafe { libc::mkdirat(dir.raw(), name.as_ptr(), mode as libc::mode_t) } != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(())
}

/// Atomically renames `from_rel` to `to_rel` with both parent directories pinned via `open_confined_dir`.
pub fn renameat_confined(root_fd: BorrowedFd<'_>, from_rel: &Path, to_rel: &Path) -> Result<(), nfsstat3> {
    let (from_parent, from_name) = split_parent_and_name(from_rel)?;
    let (to_parent, to_name) = split_parent_and_name(to_rel)?;
    let from_dir = open_confined_dir(root_fd, from_parent)?;
    let to_dir = open_confined_dir(root_fd, to_parent)?;
    if unsafe { libc::renameat(from_dir.raw(), from_name.as_ptr(), to_dir.raw(), to_name.as_ptr()) } != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a symlink atomically via `symlinkat`, enforcing `PATH_MAX = 4096` (`NFS3ERR_NAMETOOLONG`).
pub fn symlinkat_confined(root_fd: BorrowedFd<'_>, target: &[u8], link_rel: &Path) -> Result<(), nfsstat3> {
    if target.len() > SYMLINK_PATH_MAX {
        return Err(nfsstat3::NFS3ERR_NAMETOOLONG);
    }
    if target.is_empty() || target.contains(&0) {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    let c_target = os_to_cstring(target)?;
    let (parent, name) = split_parent_and_name(link_rel)?;
    let dir = open_confined_dir(root_fd, parent)?;
    if unsafe { libc::symlinkat(c_target.as_ptr(), dir.raw(), name.as_ptr()) } != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a hard link via `linkat(..., 0)` (never follows symlink), restricting source strictly to `S_IFREG`.
pub fn linkat_confined(root_fd: BorrowedFd<'_>, src_rel: &Path, dst_rel: &Path) -> Result<(), nfsstat3> {
    let (src_parent, src_name) = split_parent_and_name(src_rel)?;
    let (dst_parent, dst_name) = split_parent_and_name(dst_rel)?;
    let src_dir = open_confined_dir(root_fd, src_parent)?;
    let st = fstatat_nofollow(src_dir.raw(), &src_name)?;
    let ft = st.st_mode & libc::S_IFMT;
    if ft == libc::S_IFDIR {
        return Err(nfsstat3::NFS3ERR_ISDIR);
    }
    if ft != libc::S_IFREG {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    let dst_dir = open_confined_dir(root_fd, dst_parent)?;
    if unsafe { libc::linkat(src_dir.raw(), src_name.as_ptr(), dst_dir.raw(), dst_name.as_ptr(), 0) } != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(())
}

/// Reads a symlink target via `readlinkat` after verifying `S_IFLNK` via `fstatat(AT_SYMLINK_NOFOLLOW)`.
pub fn readlinkat_confined(root_fd: BorrowedFd<'_>, rel: &Path) -> Result<Vec<u8>, nfsstat3> {
    let (parent, name) = split_parent_and_name(rel)?;
    let dir = open_confined_dir(root_fd, parent)?;
    let st = fstatat_nofollow(dir.raw(), &name)?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFLNK {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    let mut buf = vec![0u8; SYMLINK_PATH_MAX + 1];
    let n = unsafe { libc::readlinkat(dir.raw(), name.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if n < 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// Queries real underlying filesystem statistics via `fstatvfs(root_fd)`.
pub fn statvfs_fd(root_fd: &OwnedFd) -> Result<libc::statvfs, nfsstat3> {
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    if unsafe { libc::fstatvfs(root_fd.as_fd().as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io_err_to_nfsstat(io::Error::last_os_error()));
    }
    Ok(unsafe { st.assume_init() })
}
