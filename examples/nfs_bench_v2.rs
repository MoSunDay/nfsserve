use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use nfsserve::nfs::*;
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::{default_fh_bytes_to_id, default_write_xdr_fh, DirEntry, LookupAttrResult, NFSFileSystem, ReadDirResult, ReadIntoResult, VFSCapabilities};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const NFS_PROG: u32 = 100003;
const NFS_VERS: u32 = 3;
const MNT_PROG: u32 = 100005;
const MNT_VERS: u32 = 3;

#[inline]
fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}
#[inline]
fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}
#[inline]
fn push_opaque(buf: &mut Vec<u8>, data: &[u8]) {
    push_u32(buf, data.len() as u32);
    buf.extend_from_slice(data);
    let pad = (4 - (data.len() & 3)) & 3;
    buf.extend_from_slice(&[0u8; 4][..pad]);
}
#[inline]
fn read_u32(buf: &[u8], off: &mut usize) -> u32 {
    let v = u32::from_be_bytes(buf[*off..*off + 4].try_into().unwrap());
    *off += 4;
    v
}

struct CeilingMemFS {
    file_data: Arc<Vec<u8>>,
    dir_attr: fattr3,
    file_attr: fattr3,
}

impl CeilingMemFS {
    fn new(file_size: usize) -> Self {
        Self {
            file_data: Arc::new(vec![0xABu8; file_size]),
            dir_attr: fattr3 { ftype: ftype3::NF3DIR, mode: 0o755, nlink: 2, size: 4096, used: 4096, fileid: 1, ..Default::default() },
            file_attr: fattr3 { ftype: ftype3::NF3REG, mode: 0o644, nlink: 1, size: file_size as u64, used: file_size as u64, fileid: 2, ..Default::default() },
        }
    }
}

#[async_trait]
impl NFSFileSystem for CeilingMemFS {
    fn capabilities(&self) -> VFSCapabilities { VFSCapabilities::ReadWrite }
    fn root_dir(&self) -> fileid3 { 1 }
    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        if dirid == 1 && filename.as_ref() == b"data.bin" { Ok(2) } else { Err(nfsstat3::NFS3ERR_NOENT) }
    }
    async fn lookup_bytes_with_attr(&self, dirid: fileid3, filename: &[u8]) -> Result<(fileid3, Option<fattr3>, Option<fattr3>), nfsstat3> {
        if dirid == 1 && filename == b"data.bin" { Ok((2, Some(self.file_attr), Some(self.dir_attr))) } else { Err(nfsstat3::NFS3ERR_NOENT) }
    }
    fn fh_bytes_to_id(&self, b: &[u8]) -> Result<fileid3, nfsstat3> { default_fh_bytes_to_id(b) }
    fn try_getattr_sync(&self, id: fileid3) -> Option<Result<fattr3, nfsstat3>> {
        Some(match id { 1 => Ok(self.dir_attr), 2 => Ok(self.file_attr), _ => Err(nfsstat3::NFS3ERR_NOENT) })
    }
    fn try_lookup_sync(&self, dirid: fileid3, filename: &[u8]) -> Option<LookupAttrResult> {
        Some(if dirid == 1 && filename == b"data.bin" { Ok((2, Some(self.file_attr), Some(self.dir_attr))) } else { Err(nfsstat3::NFS3ERR_NOENT) })
    }
    fn try_read_into_sync(&self, id: fileid3, offset: u64, count: u32, dst: &mut Vec<u8>) -> Option<ReadIntoResult> {
        if id != 2 { return Some(Err(nfsstat3::NFS3ERR_NOENT)); }
        let len = self.file_data.len(); let s = (offset as usize).min(len); let e = s.saturating_add(count as usize).min(len);
        dst.extend_from_slice(&self.file_data[s..e]); Some(Ok((e - s, e >= len, Some(self.file_attr))))
    }
    fn write_xdr_fh(&self, id: fileid3, out: &mut Vec<u8>) { default_write_xdr_fh(id, out); }
    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        match id { 1 => Ok(self.dir_attr), 2 => Ok(self.file_attr), _ => Err(nfsstat3::NFS3ERR_NOENT) }
    }
    async fn setattr(&self, id: fileid3, _: sattr3) -> Result<fattr3, nfsstat3> { self.getattr(id).await }
    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3> {
        if id != 2 { return Err(nfsstat3::NFS3ERR_NOENT); }
        let len = self.file_data.len();
        let start = (offset as usize).min(len);
        let end = start.saturating_add(count as usize).min(len);
        Ok((self.file_data[start..end].to_vec(), end >= len))
    }
    async fn read_into(&self, id: fileid3, offset: u64, count: u32, dst: &mut Vec<u8>) -> Result<(usize, bool, Option<fattr3>), nfsstat3> {
        if id != 2 { return Err(nfsstat3::NFS3ERR_NOENT); }
        let len = self.file_data.len();
        let start = (offset as usize).min(len);
        let end = start.saturating_add(count as usize).min(len);
        dst.extend_from_slice(&self.file_data[start..end]);
        Ok((end - start, end >= len, Some(self.file_attr)))
    }
    fn id_to_fh_into(&self, id: fileid3, out: &mut Vec<u8>) {
        out.clear();
        out.extend_from_slice(&self.serverid());
        out.extend_from_slice(&id.to_le_bytes());
    }
    async fn write(&self, id: fileid3, _: u64, _: &[u8]) -> Result<fattr3, nfsstat3> { self.getattr(id).await }
    async fn create(&self, _: fileid3, _: &filename3, _: sattr3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn create_exclusive(&self, _: fileid3, _: &filename3) -> Result<fileid3, nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn mkdir(&self, _: fileid3, _: &filename3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn remove(&self, _: fileid3, _: &filename3) -> Result<(), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn rename(&self, _: fileid3, _: &filename3, _: fileid3, _: &filename3) -> Result<(), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn readdir(&self, _: fileid3, _: fileid3, _: usize) -> Result<ReadDirResult, nfsstat3> {
        Ok(ReadDirResult { entries: vec![DirEntry { fileid: 2, name: b"data.bin".as_slice().into(), attr: self.file_attr }], end: true })
    }
    async fn symlink(&self, _: fileid3, _: &filename3, _: &nfspath3, _: &sattr3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn readlink(&self, _: fileid3) -> Result<nfspath3, nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
}

fn append_rpc_frame(out: &mut Vec<u8>, xid: u32, prog: u32, vers: u32, proc_id: u32, payload: &[u8]) {
    let msg_len = 40 + payload.len();
    push_u32(out, 0x8000_0000 | (msg_len as u32));
    for w in [xid, 0, 2, prog, vers, proc_id, 0, 0, 0, 0] {
        push_u32(out, w);
    }
    out.extend_from_slice(payload);
}

async fn read_one_reply(stream: &mut TcpStream, scratch: &mut Vec<u8>) -> (u32, usize) {
    scratch.clear();
    loop {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await.unwrap();
        let word = u32::from_be_bytes(hdr);
        let last = (word & 0x8000_0000) != 0;
        let len = (word & 0x7FFF_FFFF) as usize;
        let start = scratch.len();
        scratch.resize(start + len, 0);
        stream.read_exact(&mut scratch[start..]).await.unwrap();
        if last { break; }
    }
    let mut off = 16;
    let vlen = read_u32(scratch, &mut off) as usize;
    off += vlen + ((4 - (vlen & 3)) & 3);
    let acc = read_u32(scratch, &mut off);
    assert_eq!(acc, 0, "RPC accept_stat != 0: {acc}");
    let nfs_stat = read_u32(scratch, &mut off);
    (nfs_stat, off)
}

async fn mount_and_lookup(addr: &str, name: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let mut req = Vec::new();
    let mut p = Vec::new();
    push_opaque(&mut p, b"/");
    append_rpc_frame(&mut req, 1, MNT_PROG, MNT_VERS, 1, &p);
    stream.write_all(&req).await.unwrap();
    let mut rep = Vec::new();
    let (st, mut off) = read_one_reply(&mut stream, &mut rep).await;
    assert_eq!(st, 0);
    let flen = read_u32(&rep, &mut off) as usize;
    let root_fh = rep[off..off + flen].to_vec();

    req.clear();
    p.clear();
    push_opaque(&mut p, &root_fh);
    push_opaque(&mut p, name);
    append_rpc_frame(&mut req, 2, NFS_PROG, NFS_VERS, 3, &p);
    stream.write_all(&req).await.unwrap();
    let (st, mut off) = read_one_reply(&mut stream, &mut rep).await;
    assert_eq!(st, 0);
    let flen = read_u32(&rep, &mut off) as usize;
    let file_fh = rep[off..off + flen].to_vec();
    (root_fh, file_fh)
}

struct V2Result {
    name: &'static str,
    ops: usize,
    bytes: usize,
    secs: f64,
}

#[allow(clippy::too_many_arguments)]
async fn run_batched_ceiling<F>(
    name: &'static str,
    addr: &str,
    conns: usize,
    batch_size: usize,
    batches_per_conn: usize,
    bytes_per_op: usize,
    xid_base: u32,
    build_payload: F,
) -> V2Result
where
    F: Fn(usize) -> (u32, Vec<u8>) + Send + Sync + 'static,
{
    let build_payload = Arc::new(build_payload);
    let addr_arc = Arc::new(addr.to_string());
    let start = Instant::now();
    let mut handles = Vec::with_capacity(conns);
    for c in 0..conns {
        let bp = Arc::clone(&build_payload);
        let addr_c = Arc::clone(&addr_arc);
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr_c.as_str()).await.unwrap();
            let _ = stream.set_nodelay(true);
            let mut out = Vec::with_capacity(batch_size * 128);
            let mut rep = Vec::with_capacity(128 * 1024);
            let mut xid = xid_base + (c as u32) * 10_000_000;
            for b in 0..batches_per_conn {
                out.clear();
                for i in 0..batch_size {
                    let (proc_id, payload) = bp((c * batches_per_conn + b) * batch_size + i);
                    append_rpc_frame(&mut out, xid, NFS_PROG, NFS_VERS, proc_id, &payload);
                    xid = xid.wrapping_add(1);
                }
                stream.write_all(&out).await.unwrap();
                for _ in 0..batch_size {
                    let (st, _) = read_one_reply(&mut stream, &mut rep).await;
                    assert_eq!(st, 0, "{name} failed with nfsstat={st}");
                }
            }
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let secs = start.elapsed().as_secs_f64();
    let ops = conns * batch_size * batches_per_conn;
    V2Result {
        name,
        ops,
        bytes: ops * bytes_per_op,
        secs,
    }
}

fn spawn_mirrorfs(dir: &Path, port: u16) -> Child {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe.parent().unwrap().join("mirrorfs"))
        .arg(dir)
        .arg(port.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mirrorfs")
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_out = args.windows(2).find(|w| w[0] == "--json").map(|w| w[1].clone());

    let listener = NFSTcpListener::bind("127.0.0.1:0", CeilingMemFS::new(1024 * 1024)).await.unwrap();
    let mem_addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });
    let (mem_root, mem_file) = mount_and_lookup(&mem_addr, b"data.bin").await;

    let mut results = Vec::new();
    let fh = mem_file.clone();
    results.push(run_batched_ceiling("v2_mem_getattr_16x32", &mem_addr, 16, 32, 500, 0, 1000, move |_| {
        let mut p = Vec::with_capacity(24);
        push_opaque(&mut p, &fh);
        (1, p)
    }).await);

    let dr = mem_root.clone();
    results.push(run_batched_ceiling("v2_mem_lookup_16x32", &mem_addr, 16, 32, 500, 0, 200_000_000, move |_| {
        let mut p = Vec::with_capacity(40);
        push_opaque(&mut p, &dr);
        push_opaque(&mut p, b"data.bin");
        (3, p)
    }).await);

    let fh = mem_file.clone();
    results.push(run_batched_ceiling("v2_mem_read_64k_16x8", &mem_addr, 16, 8, 128, 65536, 400_000_000, move |_| {
        let mut p = Vec::with_capacity(32);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, 0);
        push_u32(&mut p, 65536);
        (6, p)
    }).await);

    let fh = mem_file.clone();
    results.push(run_batched_ceiling("v2_mem_read_1m_8x4", &mem_addr, 8, 4, 64, 1024 * 1024, 600_000_000, move |_| {
        let mut p = Vec::with_capacity(32);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, 0);
        push_u32(&mut p, 1024 * 1024);
        (6, p)
    }).await);

    let tmp_dir = std::env::temp_dir().join(format!("nfsserve_v2_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("big.bin"), vec![0x5Au8; 4 * 1024 * 1024]).unwrap();
    std::fs::write(tmp_dir.join("write_target.bin"), vec![0u8; 4 * 1024 * 1024]).unwrap();
    for i in 0..200 {
        std::fs::write(tmp_dir.join(format!("entry_{i:04}.txt")), b"hello").unwrap();
    }
    let mport = 11222u16;
    let maddr = format!("127.0.0.1:{mport}");
    let mut child = spawn_mirrorfs(&tmp_dir, mport);
    for _ in 0..100 {
        if TcpStream::connect(&maddr).await.is_ok() { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    let (mroot, mbig) = mount_and_lookup(&maddr, b"big.bin").await;
    let (_, mwrite) = mount_and_lookup(&maddr, b"write_target.bin").await;

    let fh = mbig.clone();
    results.push(run_batched_ceiling("v2_mirror_getattr_16x32", &maddr, 16, 32, 400, 0, 800_000_000, move |_| {
        let mut p = Vec::with_capacity(24);
        push_opaque(&mut p, &fh);
        (1, p)
    }).await);

    let fh = mbig.clone();
    results.push(run_batched_ceiling("v2_mirror_read_64k_16x8", &maddr, 16, 8, 96, 65536, 1_000_000_000, move |i| {
        let mut p = Vec::with_capacity(32);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, ((i % 64) * 65536) as u64);
        push_u32(&mut p, 65536);
        (6, p)
    }).await);

    let fh = mwrite.clone();
    let chunk = Arc::new(vec![0xCDu8; 65536]);
    results.push(run_batched_ceiling("v2_mirror_write_64k_16x8", &maddr, 16, 8, 64, 65536, 1_200_000_000, move |i| {
        let mut p = Vec::with_capacity(65600);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, ((i % 64) * 65536) as u64);
        push_u32(&mut p, 65536);
        push_u32(&mut p, 0);
        push_opaque(&mut p, &chunk);
        (7, p)
    }).await);

    let dr = mroot.clone();
    results.push(run_batched_ceiling("v2_mirror_readdirplus_200_16x4", &maddr, 16, 4, 128, 0, 1_400_000_000, move |_| {
        let mut p = Vec::with_capacity(48);
        push_opaque(&mut p, &dr);
        push_u64(&mut p, 0);
        p.extend_from_slice(&[0u8; 8]);
        push_u32(&mut p, 32768);
        push_u32(&mut p, 131072);
        (17, p)
    }).await);

    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    println!("{:<34} {:>10} {:>14} {:>12}", "V2 Ceiling Workload", "Ops", "Ops/sec", "MiB/s");
    println!("{}", "-".repeat(74));
    let mut items = Vec::new();
    for r in &results {
        let ops_s = r.ops as f64 / r.secs;
        let mib_s = (r.bytes as f64 / (1024.0 * 1024.0)) / r.secs;
        println!("{:<34} {:>10} {:>14.1} {:>12.1}", r.name, r.ops, ops_s, mib_s);
        items.push(format!(
            "  \"{}\": {{\"ops\": {}, \"secs\": {:.6}, \"ops_per_sec\": {:.2}, \"mib_per_sec\": {:.2}}}",
            r.name, r.ops, r.secs, ops_s, mib_s
        ));
    }
    if let Some(path) = json_out {
        std::fs::write(&path, format!("{{\n{}\n}}\n", items.join(",\n"))).unwrap();
    }
}
