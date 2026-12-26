use std::collections::HashMap;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use async_trait::async_trait;
use nfsserve::nfs::*;
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::mirror_fs::CachedWireDir;
use nfsserve::vfs::{default_encode_fh_bytes, default_fh_bytes_to_id, default_write_xdr_fh, DirEntry, LookupAttrResult, NFSFileSystem, ReadDirResult, ReadIntoResult, VFSCapabilities};
use nfsserve::xdr::XDR;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{oneshot, Mutex};
const NFS_PROG: u32 = 100003;
const NFS_VERS: u32 = 3;
const MNT_PROG: u32 = 100005;
const MNT_VERS: u32 = 3;
#[inline]
fn push_u32(buf: &mut Vec<u8>, v: u32) { buf.extend_from_slice(&v.to_be_bytes()); }
#[inline]
fn push_u64(buf: &mut Vec<u8>, v: u64) { buf.extend_from_slice(&v.to_be_bytes()); }
#[inline]
fn push_opaque(buf: &mut Vec<u8>, data: &[u8]) { push_u32(buf, data.len() as u32); buf.extend_from_slice(data); buf.extend_from_slice(&[0u8; 4][..(4 - (data.len() % 4)) % 4]); }
#[inline]
fn read_u32(buf: &[u8], off: &mut usize) -> u32 { let v = u32::from_be_bytes(buf[*off..*off + 4].try_into().unwrap()); *off += 4; v }
struct BenchMemFS {
    file_data: Arc<Vec<u8>>,
    dir_entries: Arc<Vec<(fileid3, filename3, fattr3)>>,
    wire_dir: Arc<CachedWireDir>,
    dir_attr: fattr3,
    file_attr: fattr3,
}
impl BenchMemFS {
    fn new(num_dir_entries: usize, file_size: usize) -> Self {
        let dir_attr = fattr3 { ftype: ftype3::NF3DIR, mode: 0o755, nlink: 2, size: 4096, used: 4096, fileid: 1, ..Default::default() };
        let file_attr = fattr3 { ftype: ftype3::NF3REG, mode: 0o644, nlink: 1, size: file_size as u64, used: file_size as u64, fileid: 2, ..Default::default() };
        let mut dir_entries: Vec<(fileid3, filename3, fattr3)> = Vec::with_capacity(num_dir_entries);
        dir_entries.push((2, b"data.bin".as_slice().into(), file_attr));
        for i in 1..num_dir_entries {
            let id = (i + 2) as u64;
            let attr = fattr3 { fileid: id, size: 1024, used: 1024, ..file_attr }; dir_entries.push((id, format!("file_{i:04}.dat").into_bytes().into(), attr));
        }
        let de: Vec<DirEntry> = dir_entries.iter().map(|(id, n, a)| DirEntry { fileid: *id, name: n.clone(), attr: *a }).collect();
        let tmp = Self { file_data: Arc::new(vec![0xABu8; file_size]), dir_entries: Arc::new(dir_entries), wire_dir: CachedWireDir::build(&[], [0; 8]), dir_attr, file_attr };
        let wire_dir = CachedWireDir::build(&de, tmp.serverid());
        Self { wire_dir, ..tmp }
    }
}
#[async_trait]
impl NFSFileSystem for BenchMemFS {
    fn capabilities(&self) -> VFSCapabilities { VFSCapabilities::ReadWrite }
    fn root_dir(&self) -> fileid3 { 1 }
    async fn lookup(&self, dirid: fileid3, filename: &filename3) -> Result<fileid3, nfsstat3> {
        self.lookup_bytes_with_attr(dirid, filename.as_ref()).await.map(|(id, _, _)| id)
    }
    async fn getattr(&self, id: fileid3) -> Result<fattr3, nfsstat3> {
        match id { 1 => Ok(self.dir_attr), 2 => Ok(self.file_attr), n if (n as usize) >= 3 && (n as usize) < self.dir_entries.len() + 2 => Ok(self.dir_entries[(n as usize) - 2].2), _ => Err(nfsstat3::NFS3ERR_NOENT) }
    }
    async fn setattr(&self, id: fileid3, _: sattr3) -> Result<fattr3, nfsstat3> { self.getattr(id).await }
    async fn read(&self, id: fileid3, offset: u64, count: u32) -> Result<(Vec<u8>, bool), nfsstat3> {
        if id != 2 { return Err(nfsstat3::NFS3ERR_NOENT); }
        let len = self.file_data.len();
        let start = (offset as usize).min(len);
        let end = start.saturating_add(count as usize).min(len);
        Ok((self.file_data[start..end].to_vec(), end >= len))
    }
    async fn read_into(&self, id: fileid3, offset: u64, count: u32, dst: &mut Vec<u8>) -> ReadIntoResult { self.try_read_into_sync(id, offset, count, dst).unwrap() }
    fn fh_bytes_to_id(&self, b: &[u8]) -> Result<fileid3, nfsstat3> { default_fh_bytes_to_id(b) }
    fn id_to_fh_into(&self, id: fileid3, out: &mut Vec<u8>) { let mut b = [0u8; 16]; default_encode_fh_bytes(id, &mut b); out.clear(); out.extend_from_slice(&b); }
    fn write_xdr_fh(&self, id: fileid3, out: &mut Vec<u8>) { default_write_xdr_fh(id, out); }
    async fn lookup_bytes_with_attr(&self, dirid: fileid3, name: &[u8]) -> LookupAttrResult { self.try_lookup_sync(dirid, name).unwrap() }
    fn try_getattr_sync(&self, id: fileid3) -> Option<Result<fattr3, nfsstat3>> {
        Some(match id { 1 => Ok(self.dir_attr), 2 => Ok(self.file_attr), n if (n as usize) >= 3 && (n as usize) < self.dir_entries.len() + 2 => Ok(self.dir_entries[(n as usize) - 2].2), _ => Err(nfsstat3::NFS3ERR_NOENT) })
    }
    fn try_lookup_sync(&self, dirid: fileid3, name: &[u8]) -> Option<LookupAttrResult> {
        if dirid != 1 { return Some(Err(nfsstat3::NFS3ERR_NOTDIR)); }
        if name == b"data.bin" { return Some(Ok((2, Some(self.file_attr), Some(self.dir_attr)))); }
        Some(self.dir_entries.iter().find(|(_, n, _)| n.as_ref() == name).map(|(id, _, a)| (*id, Some(*a), Some(self.dir_attr))).ok_or(nfsstat3::NFS3ERR_NOENT))
    }
    fn try_read_into_sync(&self, id: fileid3, offset: u64, count: u32, dst: &mut Vec<u8>) -> Option<ReadIntoResult> {
        if id != 2 { return Some(Err(nfsstat3::NFS3ERR_NOENT)); }
        let len = self.file_data.len(); let s = (offset as usize).min(len); let e = s.saturating_add(count as usize).min(len);
        dst.extend_from_slice(&self.file_data[s..e]); Some(Ok((e - s, e >= len, Some(self.file_attr))))
    }
    fn try_readdirplus_into_sync(&self, dirid: fileid3, cookie: u64, dc: usize, mc: usize, xid: u32, out: &mut Vec<u8>) -> Option<Result<(), nfsstat3>> {
        if dirid != 1 { return Some(Err(nfsstat3::NFS3ERR_NOTDIR)); }
        if mc < 108 || dc == 0 { return Some(Err(nfsstat3::NFS3ERR_TOOSMALL)); }
        let start = out.len(); out.reserve(mc.min(131_072) + 32);
        let mut hdr = [0u8; 24]; hdr[0..4].copy_from_slice(&xid.to_be_bytes()); hdr[7] = 1; out.extend_from_slice(&hdr);
        let _ = nfsstat3::NFS3_OK.serialize(out); let _ = post_op_attr::attributes(self.dir_attr).serialize(out); out.extend_from_slice(&[0u8; 8]);
        match self.wire_dir.copy_page_into(cookie, dc, mc - 108, out) {
            Ok((_, eof)) => { out.extend_from_slice(&0u32.to_be_bytes()); out.extend_from_slice(&(eof as u32).to_be_bytes()); Some(Ok(())) }
            Err(st) => { out.truncate(start); Some(Err(st)) }
        }
    }
    async fn readdirplus_into(&self, dirid: fileid3, cookie: u64, dc: usize, mc: usize, xid: u32, out: &mut Vec<u8>) -> Option<Result<(), nfsstat3>> { self.try_readdirplus_into_sync(dirid, cookie, dc, mc, xid, out) }
    async fn write(&self, id: fileid3, _: u64, _: &[u8]) -> Result<fattr3, nfsstat3> { self.getattr(id).await }
    async fn create(&self, _: fileid3, _: &filename3, _: sattr3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn create_exclusive(&self, _: fileid3, _: &filename3) -> Result<fileid3, nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn mkdir(&self, _: fileid3, _: &filename3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn remove(&self, _: fileid3, _: &filename3) -> Result<(), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn rename(&self, _: fileid3, _: &filename3, _: fileid3, _: &filename3) -> Result<(), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn readdir(&self, dirid: fileid3, start_after: fileid3, max_entries: usize) -> Result<ReadDirResult, nfsstat3> {
        if dirid != 1 { return Err(nfsstat3::NFS3ERR_NOTDIR); }
        let start_idx = if start_after == 0 { 0 } else {
            self.dir_entries.iter().position(|(id, _, _)| *id == start_after).map(|p| p + 1).ok_or(nfsstat3::NFS3ERR_BAD_COOKIE)?
        };
        let end_idx = (start_idx + max_entries).min(self.dir_entries.len());
        let entries = self.dir_entries[start_idx..end_idx].iter().map(|(id, name, attr)| DirEntry { fileid: *id, name: name.clone(), attr: *attr }).collect();
        Ok(ReadDirResult { entries, end: end_idx >= self.dir_entries.len() })
    }
    async fn symlink(&self, _: fileid3, _: &filename3, _: &nfspath3, _: &sattr3) -> Result<(fileid3, fattr3), nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
    async fn readlink(&self, _: fileid3) -> Result<nfspath3, nfsstat3> { Err(nfsstat3::NFS3ERR_NOTSUPP) }
}
struct RpcClient {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>>,
    next_xid: AtomicU32,
}
impl RpcClient {
    async fn connect(addr: &str, xid_base: u32) -> Arc<Self> {
        let stream = TcpStream::connect(addr).await.expect("connect failed");
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let pending: Arc<Mutex<HashMap<u32, oneshot::Sender<Vec<u8>>>>> = Arc::new(Mutex::new(HashMap::new()));
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if wr.write_all(&frame).await.is_err() { break; }
            }
        });
        let pending_rd = pending.clone();
        tokio::spawn(async move {
            loop {
                let mut record = Vec::new();
                loop {
                    let mut hdr = [0u8; 4];
                    if rd.read_exact(&mut hdr).await.is_err() { return; }
                    let word = u32::from_be_bytes(hdr);
                    let last = (word & 0x8000_0000) != 0;
                    let len = (word & 0x7FFF_FFFF) as usize;
                    let start = record.len();
                    record.resize(start + len, 0);
                    if rd.read_exact(&mut record[start..]).await.is_err() { return; }
                    if last { break; }
                }
                if record.len() >= 4 {
                    let xid = u32::from_be_bytes([record[0], record[1], record[2], record[3]]);
                    if let Some(ch) = pending_rd.lock().await.remove(&xid) {
                        let _ = ch.send(record);
                    }
                }
            }
        });
        Arc::new(Self { tx, pending, next_xid: AtomicU32::new(xid_base) })
    }
    async fn call(&self, prog: u32, vers: u32, proc_id: u32, payload: &[u8]) -> Vec<u8> {
        let xid = self.next_xid.fetch_add(1, Ordering::Relaxed);
        let msg_len = 40 + payload.len();
        let mut frame = Vec::with_capacity(4 + msg_len);
        push_u32(&mut frame, 0x8000_0000 | (msg_len as u32));
        for w in [xid, 0, 2, prog, vers, proc_id, 0, 0, 0, 0] {
            push_u32(&mut frame, w);
        }
        frame.extend_from_slice(payload);
        let (otx, orx) = oneshot::channel();
        self.pending.lock().await.insert(xid, otx);
        self.tx.send(frame).expect("send frame");
        orx.await.expect("rpc reply dropped")
    }
}
fn read_status(reply: &[u8]) -> (u32, usize) {
    let mut off = 16; // skip xid, mtype, rstat, verf_flavor
    let vlen = read_u32(reply, &mut off) as usize;
    off += vlen + ((4 - (vlen % 4)) % 4);
    let accept_stat = read_u32(reply, &mut off);
    assert_eq!(accept_stat, 0, "RPC accept_stat != SUCCESS: {accept_stat}");
    let nfs_stat = read_u32(reply, &mut off);
    (nfs_stat, off)
}
async fn mount_root(client: &RpcClient) -> Vec<u8> {
    let mut arg = Vec::new();
    push_opaque(&mut arg, b"/");
    let reply = client.call(MNT_PROG, MNT_VERS, 1, &arg).await;
    let (stat, mut off) = read_status(&reply);
    assert_eq!(stat, 0, "MNT failed: {stat}");
    let fh_len = read_u32(&reply, &mut off) as usize;
    reply[off..off + fh_len].to_vec()
}
async fn lookup_fh(client: &RpcClient, dir_fh: &[u8], name: &[u8]) -> Vec<u8> {
    let mut arg = Vec::new();
    push_opaque(&mut arg, dir_fh);
    push_opaque(&mut arg, name);
    let reply = client.call(NFS_PROG, NFS_VERS, 3, &arg).await;
    let (stat, mut off) = read_status(&reply);
    assert_eq!(stat, 0, "LOOKUP failed: {stat}");
    let fh_len = read_u32(&reply, &mut off) as usize;
    reply[off..off + fh_len].to_vec()
}
struct BenchResult {
    name: &'static str,
    ops: usize,
    bytes: usize,
    secs: f64,
    p50_us: f64,
    p99_us: f64,
}
impl BenchResult {
    fn ops_per_sec(&self) -> f64 { self.ops as f64 / self.secs }
    fn mib_per_sec(&self) -> f64 { (self.bytes as f64 / (1024.0 * 1024.0)) / self.secs }
}
#[allow(clippy::too_many_arguments)]
async fn run_parallel_bench<F>(
    name: &'static str,
    addr: &str,
    conns: usize,
    inflight_per_conn: usize,
    total_ops: usize,
    bytes_per_op: usize,
    xid_seed: u32,
    make_req: F,
) -> BenchResult
where
    F: Fn(usize) -> (u32, Vec<u8>) + Send + Sync + 'static,
{
    let make_req = Arc::new(make_req);
    let mut clients = Vec::with_capacity(conns);
    for c in 0..conns {
        clients.push(RpcClient::connect(addr, xid_seed + (c as u32) * 1_000_000).await);
    }
    let workers = conns * inflight_per_conn;
    let ops_per_worker = total_ops / workers;
    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);
    for w in 0..workers {
        let client = clients[w % conns].clone();
        let make_req = make_req.clone();
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(ops_per_worker);
            for i in 0..ops_per_worker {
                let (proc_id, payload) = make_req(w * ops_per_worker + i);
                let t0 = Instant::now();
                let reply = client.call(NFS_PROG, NFS_VERS, proc_id, &payload).await;
                let (stat, _) = read_status(&reply);
                assert_eq!(stat, 0, "{name} failed with nfsstat={stat}");
                lats.push(t0.elapsed().as_nanos() as u64);
            }
            lats
        }));
    }
    let mut all_lats = Vec::with_capacity(ops_per_worker * workers);
    for h in handles {
        all_lats.extend(h.await.unwrap());
    }
    let secs = start.elapsed().as_secs_f64();
    all_lats.sort_unstable();
    let executed = all_lats.len();
    BenchResult {
        name,
        ops: executed,
        bytes: executed * bytes_per_op,
        secs,
        p50_us: all_lats[executed / 2] as f64 / 1000.0,
        p99_us: all_lats[(executed * 99) / 100] as f64 / 1000.0,
    }
}
fn spawn_mirrorfs(dir: &Path) -> Child {
    let exe = std::env::current_exe().unwrap();
    Command::new(exe.parent().unwrap().join("mirrorfs"))
        .arg(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to spawn mirrorfs binary")
}
#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let json_out = args.windows(2).find(|w| w[0] == "--json").map(|w| w[1].clone());
    let listener = NFSTcpListener::bind("127.0.0.1:0", BenchMemFS::new(1000, 1024 * 1024)).await.unwrap();
    let mem_addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });
    let setup_cli = RpcClient::connect(&mem_addr, 1).await;
    let mem_root = mount_root(&setup_cli).await;
    let mem_file = lookup_fh(&setup_cli, &mem_root, b"data.bin").await;
    let mut results = Vec::new();
    let fh = mem_file.clone();
    results.push(run_parallel_bench("mem_getattr_c1", &mem_addr, 1, 1, 10_000, 0, 100_000, move |_| {
        let mut p = Vec::with_capacity(24);
        push_opaque(&mut p, &fh);
        (1, p)
    }).await);
    let fh = mem_file.clone();
    results.push(run_parallel_bench("mem_getattr_c32_sustained", &mem_addr, 4, 8, 32_000, 0, 10_000_000, move |_| {
        let mut p = Vec::with_capacity(24);
        push_opaque(&mut p, &fh);
        (1, p)
    }).await);
    let dir_fh = mem_root.clone();
    results.push(run_parallel_bench("mem_readdirplus_1000", &mem_addr, 4, 4, 1_600, 0, 30_000_000, move |_| {
        let mut p = Vec::with_capacity(48);
        push_opaque(&mut p, &dir_fh);
        push_u64(&mut p, 0);
        p.extend_from_slice(&[0u8; 8]);
        push_u32(&mut p, 65536);
        push_u32(&mut p, 262144);
        (17, p)
    }).await);
    let fh = mem_file.clone();
    results.push(run_parallel_bench("mem_read_64k_c16", &mem_addr, 4, 4, 4_000, 65536, 50_000_000, move |_| {
        let mut p = Vec::with_capacity(32);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, 0);
        push_u32(&mut p, 65536);
        (6, p)
    }).await);
    let fh = mem_file.clone();
    results.push(run_parallel_bench("mem_read_1m_c8", &mem_addr, 4, 2, 800, 1024 * 1024, 70_000_000, move |_| {
        let mut p = Vec::with_capacity(32);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, 0);
        push_u32(&mut p, 1024 * 1024);
        (6, p)
    }).await);
    let tmp_dir = std::env::temp_dir().join(format!("nfsserve_bench_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();
    std::fs::write(tmp_dir.join("big.bin"), vec![0x5Au8; 4 * 1024 * 1024]).unwrap();
    std::fs::write(tmp_dir.join("write_target.bin"), vec![0u8; 4 * 1024 * 1024]).unwrap();
    for i in 0..200 {
        std::fs::write(tmp_dir.join(format!("entry_{i:04}.txt")), b"hello").unwrap();
    }
    let mut child = spawn_mirrorfs(&tmp_dir);
    let mirror_addr = "127.0.0.1:11111";
    for _ in 0..100 {
        if TcpStream::connect(mirror_addr).await.is_ok() { break; }
        std::thread::sleep(Duration::from_millis(25));
    }
    let mcli = RpcClient::connect(mirror_addr, 90_000_000).await;
    let mroot = mount_root(&mcli).await;
    let mbig = lookup_fh(&mcli, &mroot, b"big.bin").await;
    let mwrite = lookup_fh(&mcli, &mroot, b"write_target.bin").await;
    let fh = mbig.clone();
    results.push(run_parallel_bench("mirror_getattr_c16", mirror_addr, 4, 4, 8_000, 0, 100_000_000, move |_| {
        let mut p = Vec::with_capacity(24);
        push_opaque(&mut p, &fh);
        (1, p)
    }).await);
    let fh = mbig.clone();
    results.push(run_parallel_bench("mirror_read_64k_c16", mirror_addr, 4, 4, 2_400, 65536, 120_000_000, move |i| {
        let mut p = Vec::with_capacity(32);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, ((i % 64) * 65536) as u64);
        push_u32(&mut p, 65536);
        (6, p)
    }).await);
    let fh = mwrite.clone();
    let payload_chunk = Arc::new(vec![0xCDu8; 65536]);
    results.push(run_parallel_bench("mirror_write_64k_unstable_c8", mirror_addr, 4, 2, 256, 65536, 140_000_000, move |i| {
        let mut p = Vec::with_capacity(65600);
        push_opaque(&mut p, &fh);
        push_u64(&mut p, ((i % 64) * 65536) as u64);
        push_u32(&mut p, 65536);
        push_u32(&mut p, 0);
        push_opaque(&mut p, &payload_chunk);
        (7, p)
    }).await);
    let dir_fh = mroot.clone();
    results.push(run_parallel_bench("mirror_readdirplus_200", mirror_addr, 4, 4, 800, 0, 160_000_000, move |_| {
        let mut p = Vec::with_capacity(48);
        push_opaque(&mut p, &dir_fh);
        push_u64(&mut p, 0);
        p.extend_from_slice(&[0u8; 8]);
        push_u32(&mut p, 32768);
        push_u32(&mut p, 131072);
        (17, p)
    }).await);
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    println!("{:<32} {:>10} {:>12} {:>10} {:>10} {:>10}", "Workload", "Ops", "Ops/sec", "MiB/s", "p50(us)", "p99(us)");
    println!("{}", "-".repeat(90));
    let mut json_items = Vec::new();
    for r in &results {
        println!("{:<32} {:>10} {:>12.1} {:>10.1} {:>10.1} {:>10.1}", r.name, r.ops, r.ops_per_sec(), r.mib_per_sec(), r.p50_us, r.p99_us);
        json_items.push(format!(
            "  \"{}\": {{\"ops\": {}, \"secs\": {:.6}, \"ops_per_sec\": {:.2}, \"mib_per_sec\": {:.2}, \"p50_us\": {:.2}, \"p99_us\": {:.2}}}",
            r.name, r.ops, r.secs, r.ops_per_sec(), r.mib_per_sec(), r.p50_us, r.p99_us
        ));
    }
    let json_text = format!("{{\n{}\n}}\n", json_items.join(",\n"));
    if let Some(path) = json_out {
        std::fs::write(&path, &json_text).unwrap();
    }
}
