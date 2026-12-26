mod common;

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::*;
use nfsserve::fs_util::path_setattr;
use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{nfsstat3, sattr3, set_mode3};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfsserve_r5_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_mirror(root: PathBuf, ttl: Duration) -> (String, Vec<u8>) {
    let fs = MirrorFS::with_meta_ttl(root, ttl);
    let root_fh = fs.id_to_fh(fs.root_dir()).data;
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });
    (addr, root_fh)
}

async fn lookup_fh(cli: &mut SimpleClient, dir_fh: &[u8], name: &[u8]) -> (u32, Vec<u8>) {
    let mut arg = Vec::new();
    push_opaque(&mut arg, dir_fh);
    push_opaque(&mut arg, name);
    let rep = cli.call(NFS_PROG, NFS_VERS, 3, &arg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    let status = cur.read_u32::<BigEndian>().unwrap();
    if status != 0 { return (status, Vec::new()); }
    let len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let pos = cur.position() as usize;
    (0, rep[pos..pos + len].to_vec())
}

fn push_sattr_mode(buf: &mut Vec<u8>, mode: u32) {
    buf.write_u32::<BigEndian>(1).unwrap();
    buf.write_u32::<BigEndian>(mode).unwrap();
    for _ in 0..5 { buf.write_u32::<BigEndian>(0).unwrap(); }
}

#[tokio::test]
async fn test_r5_suid_sgid_privilege_escalation_stripped() {
    let root = make_temp_dir("suid_strip");
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. CREATE with mode 0o4755 (SUID) -> SUID/SGID bits MUST be stripped on disk
    let mut carg = Vec::new();
    push_opaque(&mut carg, &root_fh);
    push_opaque(&mut carg, b"suid_bin");
    carg.write_u32::<BigEndian>(0).unwrap(); // UNCHECKED
    push_sattr_mode(&mut carg, 0o4755);
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 8, &carg).await).1.read_u32::<BigEndian>().unwrap(), 0);
    let m1 = std::fs::symlink_metadata(root.join("suid_bin")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(m1 & 0o6000, 0, "CREATE allowed SUID/SGID privilege bit! mode={m1:o}");

    // 2. SETATTR with mode 0o6755 -> SUID/SGID bits MUST be stripped on disk
    let (_, fh) = lookup_fh(&mut cli, &root_fh, b"suid_bin").await;
    let mut sarg = Vec::new();
    push_opaque(&mut sarg, &fh);
    push_sattr_mode(&mut sarg, 0o6755);
    sarg.write_u32::<BigEndian>(0).unwrap(); // guard Void
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 2, &sarg).await).1.read_u32::<BigEndian>().unwrap(), 0);
    let m2 = std::fs::symlink_metadata(root.join("suid_bin")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(m2 & 0o6000, 0, "SETATTR allowed SUID/SGID privilege bit! mode={m2:o}");

    // 3. MKDIR with mode 0o2755 (SGID) -> SGID bit MUST be stripped
    let mut marg = Vec::new();
    push_opaque(&mut marg, &root_fh);
    push_opaque(&mut marg, b"sgid_dir");
    push_sattr_mode(&mut marg, 0o2755);
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 9, &marg).await).1.read_u32::<BigEndian>().unwrap(), 0);
    let m3 = std::fs::symlink_metadata(root.join("sgid_dir")).unwrap().permissions().mode() & 0o7777;
    assert_eq!(m3 & 0o6000, 0, "MKDIR allowed SUID/SGID privilege bit! mode={m3:o}");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r5_ancestor_symlink_escape_name_max_and_link_restriction() {
    let root = make_temp_dir("ancestor_esc");
    let ext = make_temp_dir("ancestor_ext");
    std::fs::write(ext.join("secret.txt"), b"OUTSIDE_ROOT_SECRET").unwrap();
    std::fs::create_dir(root.join("sub")).unwrap();
    symlink(root.join("sub"), root.join("sym_item")).unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // Prime sub_fh while sub is a real directory
    let (st, sub_fh) = lookup_fh(&mut cli, &root_fh, b"sub").await;
    assert_eq!(st, 0);

    // Swap `sub` on disk with a symlink pointing outside export root!
    std::fs::remove_dir(root.join("sub")).unwrap();
    symlink(&ext, root.join("sub")).unwrap();

    // Attempt LOOKUP("secret.txt") inside swapped ancestor `sub_fh` -> MUST be blocked!
    let (lst, _) = lookup_fh(&mut cli, &sub_fh, b"secret.txt").await;
    assert_ne!(lst, 0, "Ancestor symlink swap escaped export root via LOOKUP!");

    // Attempt CREATE("pwn.txt") inside swapped ancestor `sub_fh` -> MUST be blocked!
    let mut carg = Vec::new();
    push_opaque(&mut carg, &sub_fh);
    push_opaque(&mut carg, b"pwn.txt");
    carg.write_u32::<BigEndian>(0).unwrap();
    push_sattr_mode(&mut carg, 0o644);
    let cstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 8, &carg).await).1.read_u32::<BigEndian>().unwrap();
    assert_ne!(cstat, 0, "Ancestor symlink swap escaped export root via CREATE!");
    assert!(!ext.join("pwn.txt").exists(), "Created file outside export root!");

    // 2. Oversized filename (> 255 bytes) -> NFS3ERR_NAMETOOLONG (63)
    let long_name = vec![b'a'; 300];
    let (nst, _) = lookup_fh(&mut cli, &root_fh, &long_name).await;
    assert_eq!(nst, nfsstat3::NFS3ERR_NAMETOOLONG as u32, "Expected NFS3ERR_NAMETOOLONG for 300B name");

    // 3. NFSPROC3_LINK on symlink source FH -> NFS3ERR_INVAL (22)
    let (sst, sym_fh) = lookup_fh(&mut cli, &root_fh, b"sym_item").await;
    assert_eq!(sst, 0);
    let mut larg = Vec::new();
    push_opaque(&mut larg, &sym_fh);
    push_opaque(&mut larg, &root_fh);
    push_opaque(&mut larg, b"hard_of_sym");
    let lstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 15, &larg).await).1.read_u32::<BigEndian>().unwrap();
    assert_eq!(lstat, nfsstat3::NFS3ERR_INVAL as u32, "LINK on symlink must return NFS3ERR_INVAL");

    // 4. MirrorFS::try_new returns Err (never panics) on missing path or regular file
    assert!(MirrorFS::try_new(root.join("nonexistent_root_dir")).is_err());
    assert!(MirrorFS::try_new(ext.join("secret.txt")).is_err());

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&ext);
}

#[tokio::test]
async fn test_r5_unpredictable_fh_generation_and_zero_fileid_rejected() {
    let (fs, _) = MockFS::new(1, false);
    let root_fh = fs.id_to_fh(1).data;
    assert_eq!(root_fh.len(), 16);

    // 1. First 8 bytes (generation) MUST NOT be a predictable UNIX_EPOCH millisecond timestamp!
    let gen = u64::from_le_bytes(root_fh[0..8].try_into().unwrap());
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    assert!(
        gen.abs_diff(now_ms) > 60_000,
        "Filehandle generation {gen} is predictable UNIX ms timestamp ({now_ms})!"
    );

    // 2. Forged FH with valid generation but reserved fileid == 0 -> NFS3ERR_BADHANDLE (10001)
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });
    let mut cli = SimpleClient::connect(&addr).await;

    let mut zero_fh = root_fh.clone();
    zero_fh[8..16].copy_from_slice(&0u64.to_le_bytes());
    let mut garg = Vec::new();
    push_opaque(&mut garg, &zero_fh);
    let grep = cli.call(NFS_PROG, NFS_VERS, 1, &garg).await;
    let gstat = parse_rpc_accepted(&grep).1.read_u32::<BigEndian>().unwrap();
    assert_eq!(gstat, nfsstat3::NFS3ERR_BADHANDLE as u32, "fileid=0 must return NFS3ERR_BADHANDLE, got {gstat}");
}

#[tokio::test]
async fn test_r5_mount_invalid_utf8_nul_and_read_write_bounds() {
    let root = make_temp_dir("mount_rw_bounds");
    std::fs::write(root.join("f.bin"), b"abcdef").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_secs(60)).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. MOUNT with invalid UTF-8 bytes -> must NOT succeed (MNT3_OK=0)
    let mut m1 = Vec::new();
    push_opaque(&mut m1, &[b'/', 0xFF, 0xFE]);
    let s1 = parse_rpc_accepted(&cli.call(MNT_PROG, MNT_VERS, 1, &m1).await).1.read_u32::<BigEndian>().unwrap();
    assert_ne!(s1, 0, "MOUNT must reject invalid UTF-8 path");

    // 2. MOUNT with embedded NUL -> must NOT succeed
    let mut m2 = Vec::new();
    push_opaque(&mut m2, b"/\0etc");
    let s2 = parse_rpc_accepted(&cli.call(MNT_PROG, MNT_VERS, 1, &m2).await).1.read_u32::<BigEndian>().unwrap();
    assert_ne!(s2, 0, "MOUNT must reject path containing NUL byte");

    let (_, f_fh) = lookup_fh(&mut cli, &root_fh, b"f.bin").await;

    // 3. READ with offset > i64::MAX -> NFS3ERR_INVAL (22)
    let mut rarg = Vec::new();
    push_opaque(&mut rarg, &f_fh);
    rarg.write_u64::<BigEndian>((i64::MAX as u64) + 100).unwrap();
    rarg.write_u32::<BigEndian>(16).unwrap();
    let rstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 6, &rarg).await).1.read_u32::<BigEndian>().unwrap();
    assert_eq!(rstat, nfsstat3::NFS3ERR_INVAL as u32, "READ offset > i64::MAX must return NFS3ERR_INVAL");

    // 4. WRITE with count > wtmax (1 MiB + 4 KiB) -> NFS3ERR_FBIG (27)
    let big_len = 1024 * 1024 + 4096;
    let mut warg = Vec::with_capacity(big_len + 64);
    push_opaque(&mut warg, &f_fh);
    warg.write_u64::<BigEndian>(0).unwrap();
    warg.write_u32::<BigEndian>(big_len as u32).unwrap();
    warg.write_u32::<BigEndian>(0).unwrap(); // UNSTABLE
    push_opaque(&mut warg, &vec![0x5Au8; big_len]);
    let wstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 7, &warg).await).1.read_u32::<BigEndian>().unwrap();
    assert_eq!(wstat, nfsstat3::NFS3ERR_FBIG as u32, "WRITE > wtmax must return NFS3ERR_FBIG, got {wstat}");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r5_chmod_nofollow_on_symlink_target() {
    let root = make_temp_dir("chmod_sym");
    let ext = std::env::temp_dir().join(format!("nfsserve_r5_chmod_{}.txt", std::process::id()));
    std::fs::write(&ext, b"keep_0644").unwrap();
    std::fs::set_permissions(&ext, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link_path = root.join("sym_to_ext");
    symlink(&ext, &link_path).unwrap();

    // Direct path_setattr with mode=0o777 on symlink must NOT chmod external target
    let sattr = sattr3 { mode: set_mode3::mode(0o777), ..Default::default() };
    let _ = path_setattr(&link_path, &sattr).await;
    let ext_mode = std::fs::symlink_metadata(&ext).unwrap().permissions().mode() & 0o777;
    assert_eq!(ext_mode, 0o644, "path_setattr followed symlink and chmodded external file!");

    let _ = std::fs::remove_file(&ext);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r5_drc_ghost_flood_and_large_frame_recovery() {
    let root = make_temp_dir("dos_drc");
    std::fs::write(root.join("ok.txt"), b"ok").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_secs(60)).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. Flood 1000 malformed WRITE calls (GARBAGE_ARGS -> abort_in_progress ghost entries)
    for _ in 0..1000 {
        let rep = cli.call(NFS_PROG, NFS_VERS, 7, &[0x00, 0x01]).await;
        assert_eq!(parse_rpc_accepted(&rep).0, 4, "expected GARBAGE_ARGS");
    }

    // 2. Send a >1 MiB frame (rejected WRITE) and verify connection recovers cleanly for normal GETATTR
    let (_, fh) = lookup_fh(&mut cli, &root_fh, b"ok.txt").await;
    let mut big = Vec::with_capacity(1024 * 1024 + 8192);
    push_opaque(&mut big, &fh);
    big.write_u64::<BigEndian>(0).unwrap();
    big.write_u32::<BigEndian>((1024 * 1024 + 4096) as u32).unwrap();
    big.write_u32::<BigEndian>(0).unwrap();
    push_opaque(&mut big, &vec![0u8; 1024 * 1024 + 4096]);
    let _ = cli.call(NFS_PROG, NFS_VERS, 7, &big).await;

    let mut garg = Vec::new();
    push_opaque(&mut garg, &fh);
    let grep = cli.call(NFS_PROG, NFS_VERS, 1, &garg).await;
    assert_eq!(parse_rpc_accepted(&grep).1.read_u32::<BigEndian>().unwrap(), 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r5_max_connections_and_slowloris_partial_frame_timeout() {
    let (fs, _) = MockFS::new(1, false);
    let mut listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    listener.with_max_connections(2);
    listener.with_io_timeouts(Duration::from_millis(120), Duration::from_secs(5));
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });

    // 1. Slowloris: send 2-byte partial RM header and stall -> server closes socket after ~120ms
    let mut slow = tokio::net::TcpStream::connect(&addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut slow, &[0x80, 0x00]).await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncReadExt::read(&mut slow, &mut buf))
        .await
        .expect("Slowloris connection was NOT closed by partial-frame timeout!")
        .unwrap();
    assert_eq!(n, 0, "expected server to close stalled Slowloris connection (EOF)");

    // 2. Max connections (2): occupy both permits, verify 3rd is served once 1st drops
    let mut c1 = SimpleClient::connect(&addr).await;
    let mut c2 = SimpleClient::connect(&addr).await;
    assert_eq!(parse_rpc_accepted(&c1.call(NFS_PROG, NFS_VERS, 0, &[]).await).0, 0);
    assert_eq!(parse_rpc_accepted(&c2.call(NFS_PROG, NFS_VERS, 0, &[]).await).0, 0);
    let mut c3 = SimpleClient::connect(&addr).await;
    drop(c1);
    assert_eq!(parse_rpc_accepted(&c3.call(NFS_PROG, NFS_VERS, 0, &[]).await).0, 0);
    drop(c2);
}
