use std::sync::Mutex;
use std::time::SystemTime;

use async_trait::async_trait;
use nfsserve::nfs::{self, fattr3, fileid3, filename3, ftype3, nfspath3, nfsstat3, nfstime3, sattr3, specdata3};
use nfsserve::tcp::*;
use nfsserve::vfs::{DirEntry, NFSFileSystem, ReadDirResult, VFSCapabilities};

const MAX_DEMO_FILE_SIZE: u64 = 64 * 1024 * 1024;
const MAX_DEMO_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DEMO_FILES: usize = 4096;

#[derive(Debug, Clone)]
enum FSContents {
    File(Vec<u8>),
    Directory(Vec<fileid3>),
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
struct FSEntry {
    id: fileid3,
    attr: fattr3,
    name: filename3,
    parent: fileid3,
    contents: FSContents,
}

#[derive(Debug)]
struct DemoState {
    entries: Vec<FSEntry>,
    total_bytes: u64,
}

fn make_file(name: &[u8], id: fileid3, parent: fileid3, contents: &[u8]) -> FSEntry {
    let attr = fattr3 {
        ftype: ftype3::NF3REG,
        mode: 0o755,
        nlink: 1,
        uid: 507,
        gid: 507,
        size: contents.len() as u64,
        used: contents.len() as u64,
        rdev: specdata3::default(),
        fsid: 0,
        fileid: id,
        atime: nfstime3::default(),
        mtime: nfstime3::default(),
        ctime: nfstime3::default(),
    };
    FSEntry {
        id,
        attr,
        name: name.into(),
        parent,
        contents: FSContents::File(contents.to_vec()),
    }
}

fn make_dir(name: &[u8], id: fileid3, parent: fileid3, contents: Vec<fileid3>) -> FSEntry {
    let attr = fattr3 {
        ftype: ftype3::NF3DIR,
        mode: 0o777,
        nlink: 2,
        uid: 507,
        gid: 507,
        size: 0,
        used: 0,
        rdev: specdata3::default(),
        fsid: 0,
        fileid: id,
        atime: nfstime3::default(),
        mtime: nfstime3::default(),
        ctime: nfstime3::default(),
    };
    FSEntry {
        id,
        attr,
        name: name.into(),
        parent,
        contents: FSContents::Directory(contents),
    }
}

fn apply_setattr_locked(state: &mut DemoState, id: fileid3, setattr: sattr3) -> Result<fattr3, nfsstat3> {
    if id == 0 {
        return Err(nfsstat3::NFS3ERR_NOENT);
    }
    let idx = usize::try_from(id).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
    let (old_len, is_dir) = {
        let entry = state.entries.get(idx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        match &entry.contents {
            FSContents::File(b) => (b.len() as u64, false),
            FSContents::Directory(_) => (0, true),
        }
    };
    if let nfs::set_size3::size(s) = setattr.size {
        if is_dir {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        }
        if s > MAX_DEMO_FILE_SIZE {
            return Err(nfsstat3::NFS3ERR_FBIG);
        }
        let next_total = state.total_bytes.saturating_sub(old_len).saturating_add(s);
        if next_total > MAX_DEMO_TOTAL_BYTES {
            return Err(nfsstat3::NFS3ERR_NOSPC);
        }
        state.total_bytes = next_total;
    }
    let entry = state.entries.get_mut(idx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
    if let nfs::set_mode3::mode(m) = setattr.mode {
        entry.attr.mode = if is_dir { m & 0o1777 } else { m & 0o0777 };
    }
    match setattr.atime {
        nfs::set_atime::DONT_CHANGE => {},
        nfs::set_atime::SET_TO_CLIENT_TIME(c) => entry.attr.atime = c,
        nfs::set_atime::SET_TO_SERVER_TIME => {
            let d = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
            entry.attr.atime.seconds = d.as_secs() as u32;
            entry.attr.atime.nseconds = d.subsec_nanos();
        },
    }
    match setattr.mtime {
        nfs::set_mtime::DONT_CHANGE => {},
        nfs::set_mtime::SET_TO_CLIENT_TIME(c) => entry.attr.mtime = c,
        nfs::set_mtime::SET_TO_SERVER_TIME => {
            let d = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
            entry.attr.mtime.seconds = d.as_secs() as u32;
            entry.attr.mtime.nseconds = d.subsec_nanos();
        },
    }
    if let nfs::set_uid3::uid(u) = setattr.uid {
        entry.attr.uid = u;
    }
    if let nfs::set_gid3::gid(g) = setattr.gid {
        entry.attr.gid = g;
    }
    if let nfs::set_size3::size(s) = setattr.size {
        if let FSContents::File(bytes) = &mut entry.contents {
            bytes.resize(s as usize, 0);
            entry.attr.size = s;
            entry.attr.used = s;
        }
    }
    Ok(entry.attr)
}

#[derive(Debug)]
pub struct DemoFS {
    fs: Mutex<DemoState>,
    rootdir: fileid3,
}

impl Default for DemoFS {
    fn default() -> DemoFS {
        let entries = vec![
            make_file(b"", 0, 0, &[]),
            make_dir(b"/", 1, 1, vec![2, 3, 4]),
            make_file(b"a.txt", 2, 1, b"hello world\n"),
            make_file(b"b.txt", 3, 1, b"Greetings to xet data\n"),
            make_dir(b"another_dir", 4, 1, vec![5]),
            make_file(b"thisworks.txt", 5, 4, b"i hope\n"),
        ];
        let total_bytes: u64 = entries.iter().map(|e| e.attr.size).sum();
        DemoFS {
            fs: Mutex::new(DemoState { entries, total_bytes }),
            rootdir: 1,
        }
    }
}

#[async_trait]
impl NFSFileSystem for DemoFS {
    fn root_dir(&self) -> fileid3 {
        self.rootdir
    }

    fn capabilities(&self) -> VFSCapabilities {
        VFSCapabilities::ReadWrite
    }

    async fn write(&self, id: fileid3, offset: u64, data: &[u8]) -> Result<fattr3, nfsstat3> {
        if id == 0 {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        let idx = usize::try_from(id).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let end_u64 = offset.checked_add(data.len() as u64).ok_or(nfsstat3::NFS3ERR_FBIG)?;
        if end_u64 > MAX_DEMO_FILE_SIZE {
            return Err(nfsstat3::NFS3ERR_FBIG);
        }
        let mut state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        let old_len = {
            let entry = state.entries.get(idx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let FSContents::File(bytes) = &entry.contents else {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            };
            bytes.len() as u64
        };
        let new_len = old_len.max(end_u64);
        let next_total = state.total_bytes.saturating_sub(old_len).saturating_add(new_len);
        if next_total > MAX_DEMO_TOTAL_BYTES {
            return Err(nfsstat3::NFS3ERR_NOSPC);
        }
        state.total_bytes = next_total;
        let entry = state.entries.get_mut(idx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let FSContents::File(bytes) = &mut entry.contents else {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        };
        let start = offset as usize;
        let end = end_u64 as usize;
        if end > bytes.len() {
            bytes.resize(end, 0);
        }
        bytes[start..end].copy_from_slice(data);
        let fssize = bytes.len() as u64;
        entry.attr.size = fssize;
        entry.attr.used = fssize;
        Ok(entry.attr)
    }

    async fn create(&self, dirid: fileid3, filename: &filename3, attr: sattr3) -> Result<(fileid3, fattr3), nfsstat3> {
        if filename.len() > 255 {
            return Err(nfsstat3::NFS3ERR_NAMETOOLONG);
        }
        if filename.is_empty()
            || filename.as_ref() == b"."
            || filename.as_ref() == b".."
            || filename.contains(&b'/')
            || filename.contains(&0)
        {
            return Err(nfsstat3::NFS3ERR_INVAL);
        }
        if dirid == 0 {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        let didx = usize::try_from(dirid).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let mut state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        let existing_id = {
            let dir_entry = state.entries.get(didx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
            let FSContents::Directory(children) = &dir_entry.contents else {
                return Err(nfsstat3::NFS3ERR_NOTDIR);
            };
            children.iter().copied().find(|&cid| {
                state
                    .entries
                    .get(cid as usize)
                    .is_some_and(|e| e.name.as_ref() == filename.as_ref())
            })
        };
        if let Some(cid) = existing_id {
            if matches!(
                state.entries.get(cid as usize).map(|e| &e.contents),
                Some(FSContents::Directory(_))
            ) {
                return Err(nfsstat3::NFS3ERR_ISDIR);
            }
            let fattr = apply_setattr_locked(&mut state, cid, attr)?;
            return Ok((cid, fattr));
        }
        if state.entries.len() >= MAX_DEMO_FILES {
            return Err(nfsstat3::NFS3ERR_NOSPC);
        }
        if let nfs::set_size3::size(s) = attr.size {
            if s > MAX_DEMO_FILE_SIZE {
                return Err(nfsstat3::NFS3ERR_FBIG);
            }
            if state.total_bytes.saturating_add(s) > MAX_DEMO_TOTAL_BYTES {
                return Err(nfsstat3::NFS3ERR_NOSPC);
            }
        }
        let newid = state.entries.len() as fileid3;
        state.entries.push(make_file(filename.as_ref(), newid, dirid, b""));
        if let Some(dir_entry) = state.entries.get_mut(didx) {
            if let FSContents::Directory(dir) = &mut dir_entry.contents {
                dir.push(newid);
            }
        }
        let fattr = apply_setattr_locked(&mut state, newid, attr)?;
        Ok((newid, fattr))
    }

    async fn create_exclusive(&self, _dirid: fileid3, _filename: &filename3) -> Result<fileid3, nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }

    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        if dirid == 0 {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        let didx = usize::try_from(dirid).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get(didx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let FSContents::Directory(dir) = &entry.contents else {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        };
        if filename[..] == *b"." {
            return Ok(dirid);
        }
        if filename[..] == *b".." {
            return Ok(entry.parent);
        }
        for i in dir {
            if let Some(f) = state.entries.get(*i as usize) {
                if f.name[..] == filename[..] {
                    return Ok(*i);
                }
            }
        }
        Err(nfsstat3::NFS3ERR_NOENT)
    }

    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        if id == 0 {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        let idx = usize::try_from(id).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get(idx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        Ok(entry.attr)
    }

    async fn setattr(&self, id: fileid3, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        let mut state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        apply_setattr_locked(&mut state, id, setattr)
    }

    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3> {
        if id == 0 {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        let idx = usize::try_from(id).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get(idx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let FSContents::File(bytes) = &entry.contents else {
            return Err(nfsstat3::NFS3ERR_ISDIR);
        };
        let start = usize::try_from(offset).unwrap_or(bytes.len()).min(bytes.len());
        let end = start.saturating_add(count as usize).min(bytes.len());
        Ok((bytes[start..end].to_vec(), end >= bytes.len()))
    }

    async fn readdir(&self, dirid: fileid3, start_after: fileid3, max_entries: usize) -> Result<ReadDirResult, nfsstat3> {
        if dirid == 0 {
            return Err(nfsstat3::NFS3ERR_NOENT);
        }
        let didx = usize::try_from(dirid).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        let state = self.fs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = state.entries.get(didx).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let FSContents::Directory(dir) = &entry.contents else {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        };
        let mut ret = ReadDirResult { entries: Vec::new(), end: false };
        let start_index = if start_after > 0 {
            dir.iter().position(|&r| r == start_after).map(|p| p + 1).ok_or(nfsstat3::NFS3ERR_BAD_COOKIE)?
        } else {
            0
        };
        let remaining_length = dir.len() - start_index;
        for i in &dir[start_index..] {
            ret.entries.push(DirEntry {
                fileid: *i,
                name: state.entries[(*i) as usize].name.clone(),
                attr: state.entries[(*i) as usize].attr,
            });
            if ret.entries.len() >= max_entries {
                break;
            }
        }
        if ret.entries.len() == remaining_length {
            ret.end = true;
        }
        Ok(ret)
    }

    async fn remove(&self, _dirid: fileid3, _filename: &filename3) -> Result<(), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn rename(&self, _fd: fileid3, _fn: &filename3, _td: fileid3, _tn: &filename3) -> Result<(), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn mkdir(&self, _dirid: fileid3, _dirname: &filename3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_ROFS) }
    async fn symlink(&self, _dirid: fileid3, _l: &filename3, _s: &nfspath3, _a: &sattr3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_ROFS) }
    async fn readlink(&self, _id: fileid3) -> Result<nfspath3, nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
}

const HOSTPORT: u32 = 11111;

#[tokio::main]
async fn main() {
    let max_level = match std::env::var("RUST_LOG").as_deref() {
        Ok("trace") => tracing::Level::TRACE,
        Ok("debug") => tracing::Level::DEBUG,
        Ok("info") => tracing::Level::INFO,
        _ => tracing::Level::WARN,
    };
    tracing_subscriber::fmt().with_max_level(max_level).with_writer(std::io::stderr).init();
    let listener = NFSTcpListener::bind(&format!("127.0.0.1:{HOSTPORT}"), DemoFS::default()).await.unwrap();
    listener.handle_forever().await.unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn test_demofs_inplace_write_setattr_mode_and_bounds() {
        let fs = Arc::new(DemoFS::default());
        fs.write(2, 0, b"HELLO").await.unwrap();
        let (data, _) = fs.read(2, 0, 64).await.unwrap();
        assert_eq!(data, b"HELLO world\n");

        // Reserved id == 0, invalid id, and dir write
        assert!(matches!(fs.getattr(0).await, Err(nfsstat3::NFS3ERR_NOENT)));
        assert!(matches!(fs.write(0, 0, b"x").await, Err(nfsstat3::NFS3ERR_NOENT)));
        assert!(matches!(fs.write(999, 0, b"x").await, Err(nfsstat3::NFS3ERR_NOENT)));
        assert!(matches!(fs.write(1, 0, b"x").await, Err(nfsstat3::NFS3ERR_ISDIR)));

        // setattr strips SUID/SGID on files and directories
        let attr = fs.setattr(2, sattr3 { mode: nfs::set_mode3::mode(0o6740), ..Default::default() }).await.unwrap();
        assert_eq!(attr.mode, 0o0740);
        let dattr = fs.setattr(1, sattr3 { mode: nfs::set_mode3::mode(0o7755), ..Default::default() }).await.unwrap();
        assert_eq!(dattr.mode, 0o1755);

        // create over existing directory -> ISDIR; >255 -> NAMETOOLONG; NUL -> INVAL
        assert!(matches!(fs.create(1, &b"another_dir"[..].into(), sattr3::default()).await, Err(nfsstat3::NFS3ERR_ISDIR)));
        assert!(matches!(fs.create(1, &vec![b'x'; 256].into(), sattr3::default()).await, Err(nfsstat3::NFS3ERR_NAMETOOLONG)));
        assert!(matches!(fs.create(1, &b"a\0b"[..].into(), sattr3::default()).await, Err(nfsstat3::NFS3ERR_INVAL)));

        // Concurrent create for same name produces ZERO duplicate directory entries
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let fsc = Arc::clone(&fs);
            tasks.push(tokio::spawn(async move { fsc.create(1, &b"race.txt"[..].into(), sattr3::default()).await.unwrap().0 }));
        }
        let mut ids = Vec::new();
        for t in tasks { ids.push(t.await.unwrap()); }
        assert!(ids.iter().all(|&id| id == ids[0]), "concurrent create produced duplicate IDs: {ids:?}");

        // Huge offset/size -> FBIG; dir size -> ISDIR; global 256 MiB total quota -> NOSPC
        assert!(matches!(fs.write(2, 10_000_000_000, b"oom").await, Err(nfsstat3::NFS3ERR_FBIG)));
        assert!(matches!(fs.setattr(2, sattr3 { size: nfs::set_size3::size(128 * 1024 * 1024), ..Default::default() }).await, Err(nfsstat3::NFS3ERR_FBIG)));
        assert!(matches!(fs.setattr(1, sattr3 { size: nfs::set_size3::size(0), ..Default::default() }).await, Err(nfsstat3::NFS3ERR_ISDIR)));
        for i in 0..4 {
            let name: filename3 = format!("big_{i}.bin").into_bytes().into();
            let (id, _) = fs.create(1, &name, sattr3::default()).await.unwrap();
            fs.setattr(id, sattr3 { size: nfs::set_size3::size(60 * 1024 * 1024), ..Default::default() }).await.unwrap();
        }
        let (id5, _) = fs.create(1, &b"big_5.bin"[..].into(), sattr3::default()).await.unwrap();
        assert!(matches!(
            fs.setattr(id5, sattr3 { size: nfs::set_size3::size(32 * 1024 * 1024), ..Default::default() }).await,
            Err(nfsstat3::NFS3ERR_NOSPC)
        ));
    }
}
