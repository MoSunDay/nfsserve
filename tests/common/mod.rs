#![allow(dead_code)]

use std::io::Cursor;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use byteorder::{BigEndian, ReadBytesExt};
use nfsserve::nfs::*;
use nfsserve::vfs::{DirEntry, NFSFileSystem, ReadDirResult, VFSCapabilities};
use tokio::net::TcpStream;

pub const NFS_PROG: u32 = 100003;
pub const NFS_VERS: u32 = 3;
pub const MNT_PROG: u32 = 100005;
pub const MNT_VERS: u32 = 3;
pub const PMAP_PROG: u32 = 100000;
pub const PMAP_VERS: u32 = 2;

pub struct SimpleClient {
    stream: TcpStream,
    xid: AtomicU32,
}

impl SimpleClient {
    pub async fn connect(addr: &str) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connect");
        let _ = stream.set_nodelay(true);
        Self {
            stream,
            xid: AtomicU32::new(1),
        }
    }

    pub async fn send_raw_frame(&mut self, data: &[u8]) {
        tokio::io::AsyncWriteExt::write_all(&mut self.stream, data).await.expect("write raw");
    }

    pub async fn call_with_xid(
        &mut self,
        xid: u32,
        rpcvers: u32,
        prog: u32,
        vers: u32,
        proc_id: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let msg_len = 40 + payload.len();
        let mut frame = Vec::with_capacity(4 + msg_len);
        for w in [0x8000_0000 | (msg_len as u32), xid, 0, rpcvers, prog, vers, proc_id, 0, 0, 0, 0] {
            frame.extend_from_slice(&w.to_be_bytes());
        }
        frame.extend_from_slice(payload);
        tokio::io::AsyncWriteExt::write_all(&mut self.stream, &frame).await.expect("write call");
        self.read_record().await
    }

    pub async fn call(&mut self, prog: u32, vers: u32, proc_id: u32, payload: &[u8]) -> Vec<u8> {
        let xid = self.xid.fetch_add(1, Ordering::Relaxed);
        self.call_with_xid(xid, 2, prog, vers, proc_id, payload).await
    }

    pub async fn read_record(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut record = Vec::new();
            loop {
                let mut hdr = [0u8; 4];
                tokio::io::AsyncReadExt::read_exact(&mut self.stream, &mut hdr).await.expect("read hdr");
                let word = u32::from_be_bytes(hdr);
                let last = (word & 0x8000_0000) != 0;
                let len = (word & 0x7FFF_FFFF) as usize;
                let start = record.len();
                record.resize(start + len, 0);
                tokio::io::AsyncReadExt::read_exact(&mut self.stream, &mut record[start..]).await.expect("read body");
                if last {
                    break;
                }
            }
            record
        })
        .await
        .expect("timed out waiting for RPC reply")
    }
}

pub fn push_opaque(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
    let pad = (4 - (data.len() % 4)) % 4;
    buf.extend_from_slice(&[0u8; 4][..pad]);
}

pub fn parse_rpc_accepted(reply: &[u8]) -> (u32, Cursor<&[u8]>) {
    let mut cur = Cursor::new(reply);
    let _xid = cur.read_u32::<BigEndian>().unwrap();
    let mtype = cur.read_u32::<BigEndian>().unwrap();
    assert_eq!(mtype, 1, "expected REPLY");
    let rstat = cur.read_u32::<BigEndian>().unwrap();
    assert_eq!(rstat, 0, "expected MSG_ACCEPTED");
    let _vflavor = cur.read_u32::<BigEndian>().unwrap();
    let vlen = cur.read_u32::<BigEndian>().unwrap() as usize;
    let pad = (4 - (vlen % 4)) % 4;
    cur.set_position(cur.position() + (vlen + pad) as u64);
    let accept_stat = cur.read_u32::<BigEndian>().unwrap();
    (accept_stat, cur)
}

pub fn skip_wcc_data(cur: &mut Cursor<&[u8]>) {
    let has_before = cur.read_u32::<BigEndian>().unwrap();
    if has_before != 0 {
        cur.set_position(cur.position() + 24);
    }
    let has_after = cur.read_u32::<BigEndian>().unwrap();
    if has_after != 0 {
        cur.set_position(cur.position() + 84);
    }
}

pub fn skip_post_op_attr(cur: &mut Cursor<&[u8]>) {
    let has_attr = cur.read_u32::<BigEndian>().unwrap();
    if has_attr != 0 {
        cur.set_position(cur.position() + 84);
    }
}

pub struct TestState {
    pub files: Vec<(fileid3, Vec<u8>, fattr3, Vec<u8>)>,
    pub create_calls: usize,
    pub setattr_calls: usize,
    pub fail_fsinfo: bool,
    pub readonly: bool,
}

pub struct MockFS {
    pub state: Arc<Mutex<TestState>>,
}

impl MockFS {
    pub fn new(num_files: usize, readonly: bool) -> (Self, Arc<Mutex<TestState>>) {
        let mut files = Vec::new();
        for i in 0..num_files {
            let id = (i + 10) as u64;
            let name = format!("item_{i:03}.txt").into_bytes();
            let attr = fattr3 {
                ftype: ftype3::NF3REG,
                mode: 0o755,
                nlink: 1,
                size: 16,
                used: 16,
                fileid: id,
                ctime: nfstime3 { seconds: 1000, nseconds: 50 },
                mtime: nfstime3 { seconds: 1000, nseconds: 50 },
                ..Default::default()
            };
            files.push((id, name, attr, vec![0x41; 16]));
        }
        let state = Arc::new(Mutex::new(TestState {
            files,
            create_calls: 0,
            setattr_calls: 0,
            fail_fsinfo: false,
            readonly,
        }));
        (Self { state: state.clone() }, state)
    }
}

#[async_trait]
impl NFSFileSystem for MockFS {
    fn capabilities(&self) -> VFSCapabilities {
        if self.state.lock().unwrap().readonly {
            VFSCapabilities::ReadOnly
        } else {
            VFSCapabilities::ReadWrite
        }
    }
    fn root_dir(&self) -> fileid3 {
        1
    }
    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        if dirid != 1 {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        }
        let st = self.state.lock().unwrap();
        st.files
            .iter()
            .find(|(_, n, _, _)| n.as_slice() == filename.as_ref())
            .map(|(id, _, _, _)| *id)
            .ok_or(nfsstat3::NFS3ERR_NOENT)
    }
    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        if id == 1 {
            return Ok(fattr3 {
                ftype: ftype3::NF3DIR,
                mode: 0o755,
                nlink: 2,
                size: 4096,
                used: 4096,
                fileid: 1,
                ..Default::default()
            });
        }
        let st = self.state.lock().unwrap();
        st.files
            .iter()
            .find(|(fid, _, _, _)| *fid == id)
            .map(|(_, _, attr, _)| *attr)
            .ok_or(nfsstat3::NFS3ERR_NOENT)
    }
    async fn setattr(&self, id: fileid3, setattr: sattr3) -> Result<fattr3, nfsstat3> {
        let mut st = self.state.lock().unwrap();
        st.setattr_calls += 1;
        let entry = st.files.iter_mut().find(|(fid, _, _, _)| *fid == id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if let set_size3::size(sz) = setattr.size {
            entry.2.size = sz;
            entry.3.resize(sz as usize, 0);
        }
        Ok(entry.2)
    }
    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3> {
        let st = self.state.lock().unwrap();
        let entry = st.files.iter().find(|(fid, _, _, _)| *fid == id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let start = (offset as usize).min(entry.3.len());
        let end = (start + count as usize).min(entry.3.len());
        Ok((entry.3[start..end].to_vec(), end >= entry.3.len()))
    }
    async fn write(&self, id: fileid3, offset: u64, data: &[u8]) -> Result<fattr3, nfsstat3> {
        let mut st = self.state.lock().unwrap();
        let entry = st.files.iter_mut().find(|(fid, _, _, _)| *fid == id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let end = offset as usize + data.len();
        if end > entry.3.len() {
            entry.3.resize(end, 0);
        }
        entry.3[offset as usize..end].copy_from_slice(data);
        entry.2.size = entry.3.len() as u64;
        Ok(entry.2)
    }
    async fn create(&self, _: fileid3, filename: &filename3, _: sattr3) -> Result<(fileid3, fattr3), nfsstat3> {
        let mut st = self.state.lock().unwrap();
        st.create_calls += 1;
        let id = 1000 + st.files.len() as u64;
        let attr = fattr3 {
            ftype: ftype3::NF3REG,
            mode: 0o644,
            nlink: 1,
            fileid: id,
            ..Default::default()
        };
        st.files.push((id, filename.0.clone(), attr, Vec::new()));
        Ok((id, attr))
    }
    async fn create_exclusive(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        let (id, _) = self.create(dirid, filename, sattr3::default()).await?;
        Ok(id)
    }
    async fn mkdir(&self, _: fileid3, _: &filename3) -> Result<(fileid3, fattr3), nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }
    async fn remove(&self, _: fileid3, filename: &filename3) -> Result<(), nfsstat3> {
        let mut st = self.state.lock().unwrap();
        let pos = st.files.iter().position(|(_, n, _, _)| n.as_slice() == filename.as_ref()).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        st.files.remove(pos);
        Ok(())
    }
    async fn rename(&self, _: fileid3, _: &filename3, _: fileid3, _: &filename3) -> Result<(), nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOENT)
    }
    async fn readdir(&self, dirid: fileid3, start_after: fileid3, max_entries: usize) -> Result<ReadDirResult, nfsstat3> {
        if dirid != 1 {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        }
        let st = self.state.lock().unwrap();
        let start_idx = if start_after == 0 {
            0
        } else {
            st.files
                .iter()
                .position(|(id, _, _, _)| *id == start_after)
                .map(|p| p + 1)
                .ok_or(nfsstat3::NFS3ERR_BAD_COOKIE)?
        };
        let end_idx = (start_idx + max_entries).min(st.files.len());
        let entries = st.files[start_idx..end_idx]
            .iter()
            .map(|(id, n, attr, _)| DirEntry {
                fileid: *id,
                name: n.clone().into(),
                attr: *attr,
            })
            .collect();
        Ok(ReadDirResult {
            entries,
            end: end_idx >= st.files.len(),
        })
    }
    async fn symlink(&self, _: fileid3, _: &filename3, _: &nfspath3, _: &sattr3) -> Result<(fileid3, fattr3), nfsstat3> {
        Err(nfsstat3::NFS3ERR_NOTSUPP)
    }
    async fn readlink(&self, _: fileid3) -> Result<nfspath3, nfsstat3> {
        Err(nfsstat3::NFS3ERR_INVAL)
    }
    async fn fsinfo(&self, root_fileid: fileid3) -> Result<fsinfo3, nfsstat3> {
        if self.state.lock().unwrap().fail_fsinfo {
            return Err(nfsstat3::NFS3ERR_IO);
        }
        let attr = self.getattr(root_fileid).await.ok().map(post_op_attr::attributes).unwrap_or(post_op_attr::Void);
        Ok(fsinfo3 {
            obj_attributes: attr,
            rtmax: 1024 * 1024,
            rtpref: 1024 * 1024,
            rtmult: 1024 * 1024,
            wtmax: 1024 * 1024,
            wtpref: 1024 * 1024,
            wtmult: 1024 * 1024,
            dtpref: 1024 * 1024,
            maxfilesize: 128 * 1024 * 1024 * 1024,
            time_delta: nfstime3 { seconds: 0, nseconds: 1_000_000 },
            properties: FSF_SYMLINK | FSF_HOMOGENEOUS | FSF_CANSETTIME,
        })
    }
}
