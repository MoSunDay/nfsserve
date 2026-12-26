mod common;

use std::io::Cursor;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::time::Duration;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::*;
use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{nfsstat3, FSF_LINK};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;
use tokio::net::TcpStream;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfsserve_r3_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_mirror(root: PathBuf) -> (String, Vec<u8>) {
    let fs = MirrorFS::with_meta_ttl(root, Duration::from_secs(60));
    let root_fh = fs.id_to_fh(fs.root_dir()).data;
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });
    (addr, root_fh)
}

async fn send_auth_call(
    addr: &str, xid: u32, proc_id: u32, flavor: u32, cred: &[u8], payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let mut body = Vec::new();
    for w in [xid, 0u32, 2u32, NFS_PROG, NFS_VERS, proc_id, flavor] {
        body.extend_from_slice(&w.to_be_bytes());
    }
    push_opaque(&mut body, cred);
    body.extend_from_slice(&[0u8; 8]); // AUTH_NULL verf
    body.extend_from_slice(payload);
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(0x8000_0000u32 | (body.len() as u32)).to_be_bytes());
    frame.extend_from_slice(&body);
    tokio::io::AsyncWriteExt::write_all(&mut stream, &frame).await.unwrap();
    tokio::time::timeout(Duration::from_millis(600), async {
        let mut hdr = [0u8; 4];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut hdr).await.map_err(|_| "eof")?;
        let len = (u32::from_be_bytes(hdr) & 0x7FFF_FFFF) as usize;
        let mut rec = vec![0u8; len];
        tokio::io::AsyncReadExt::read_exact(&mut stream, &mut rec).await.map_err(|_| "eof_body")?;
        Ok(rec)
    })
    .await
    .map_err(|_| "timeout_silent_drop")?
}

async fn lookup_fh(cli: &mut SimpleClient, dir_fh: &[u8], name: &str) -> (u32, Vec<u8>) {
    let mut arg = Vec::new();
    push_opaque(&mut arg, dir_fh);
    push_opaque(&mut arg, name.as_bytes());
    let rep = cli.call(NFS_PROG, NFS_VERS, 3, &arg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    let status = cur.read_u32::<BigEndian>().unwrap();
    if status != 0 {
        return (status, Vec::new());
    }
    let len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let pos = cur.position() as usize;
    (0, rep[pos..pos + len].to_vec())
}

fn assert_auth_denied(rep: &[u8], xid: u32, expect_stat: u32) {
    let mut cur = Cursor::new(rep);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), xid);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 1, "expected REPLY");
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 1, "expected MSG_DENIED");
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 1, "expected AUTH_ERROR");
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), expect_stat);
}

#[tokio::test]
async fn test_r3_rpc_garbage_args_and_auth_errors() {
    let (fs, _) = MockFS::new(1, false);
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move { let _ = listener.handle_forever().await; });

    // 1. Valid call_body for GETATTR(1) with truncated 2-byte args -> GARBAGE_ARGS (4)
    let rep = send_auth_call(&addr, 101, 1, 0, &[], &[0, 0])
        .await
        .expect("server silently dropped malformed GETATTR instead of GARBAGE_ARGS");
    assert_eq!(parse_rpc_accepted(&rep).0, 4, "expected GARBAGE_ARGS (4)");

    // 2. Malformed AUTH_UNIX -> MSG_DENIED / AUTH_ERROR / AUTH_BADCRED (1)
    let rep = send_auth_call(&addr, 102, 0, 1, &[0xFF; 4], &[])
        .await
        .expect("server silently dropped malformed AUTH_UNIX instead of AUTH_BADCRED");
    assert_auth_denied(&rep, 102, 1);

    // 3. Unknown auth flavor RPCSEC_GSS(6) -> MSG_DENIED / AUTH_ERROR / AUTH_TOOWEAK (5)
    let rep = send_auth_call(&addr, 103, 0, 6, &[0, 0, 0, 1], &[])
        .await
        .expect("server silently dropped RPCSEC_GSS instead of AUTH_TOOWEAK");
    assert_auth_denied(&rep, 103, 5);
}

#[tokio::test]
async fn test_r3_mirrorfs_symlink_read_write_escape_blocked() {
    let root = make_temp_dir("sym_escape");
    let secret = std::env::temp_dir().join(format!("nfsserve_r3_secret_{}.txt", std::process::id()));
    std::fs::write(&secret, b"TOP_SECRET_HOST_DATA").unwrap();
    symlink(&secret, root.join("escape_link")).unwrap();

    let (addr, root_fh) = start_mirror(root.clone()).await;
    let mut cli = SimpleClient::connect(&addr).await;
    let (st, link_fh) = lookup_fh(&mut cli, &root_fh, "escape_link").await;
    assert_eq!(st, 0);

    // READ on symlink FH -> MUST be NFS3ERR_INVAL (22)
    let mut rarg = Vec::new();
    push_opaque(&mut rarg, &link_fh);
    rarg.write_u64::<BigEndian>(0).unwrap();
    rarg.write_u32::<BigEndian>(64).unwrap();
    let rrep = cli.call(NFS_PROG, NFS_VERS, 6, &rarg).await;
    let (acc, mut rcur) = parse_rpc_accepted(&rrep);
    assert_eq!(acc, 0);
    let rstat = rcur.read_u32::<BigEndian>().unwrap();
    assert_eq!(rstat, nfsstat3::NFS3ERR_INVAL as u32, "READ on symlink escaped root! status={rstat}");

    // WRITE on symlink FH -> MUST be NFS3ERR_INVAL (22) and secret untouched
    let mut warg = Vec::new();
    push_opaque(&mut warg, &link_fh);
    warg.write_u64::<BigEndian>(0).unwrap();
    warg.write_u32::<BigEndian>(5).unwrap();
    warg.write_u32::<BigEndian>(2).unwrap();
    push_opaque(&mut warg, b"PWNED");
    let wrep = cli.call(NFS_PROG, NFS_VERS, 7, &warg).await;
    let (acc, mut wcur) = parse_rpc_accepted(&wrep);
    assert_eq!(acc, 0);
    let wstat = wcur.read_u32::<BigEndian>().unwrap();
    assert_eq!(wstat, nfsstat3::NFS3ERR_INVAL as u32, "WRITE on symlink escaped root! status={wstat}");
    assert_eq!(std::fs::read(&secret).unwrap(), b"TOP_SECRET_HOST_DATA");

    let _ = std::fs::remove_file(&secret);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r3_nfsproc3_link_and_fsinfo_pathconf() {
    let root = make_temp_dir("hardlink");
    std::fs::write(root.join("orig.txt"), b"hardlink_payload").unwrap();
    std::fs::create_dir(root.join("subdir")).unwrap();
    let (addr, root_fh) = start_mirror(root.clone()).await;
    let mut cli = SimpleClient::connect(&addr).await;

    let mut fsarg = Vec::new();
    push_opaque(&mut fsarg, &root_fh);
    let fsrep = cli.call(NFS_PROG, NFS_VERS, 19, &fsarg).await;
    let (acc, mut fscur) = parse_rpc_accepted(&fsrep);
    assert_eq!(acc, 0);
    assert_eq!(fscur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut fscur);
    for _ in 0..7 { let _ = fscur.read_u32::<BigEndian>().unwrap(); }
    let _ = (fscur.read_u64::<BigEndian>().unwrap(), fscur.read_u64::<BigEndian>().unwrap());
    let props = fscur.read_u32::<BigEndian>().unwrap();
    assert_ne!(props & FSF_LINK, 0, "MirrorFS FSINFO must advertise FSF_LINK");

    let pcrep = cli.call(NFS_PROG, NFS_VERS, 20, &fsarg).await;
    let (acc, mut pccur) = parse_rpc_accepted(&pcrep);
    assert_eq!(acc, 0);
    assert_eq!(pccur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut pccur);
    assert!(pccur.read_u32::<BigEndian>().unwrap() > 0, "PATHCONF linkmax must be > 0");

    let (st, orig_fh) = lookup_fh(&mut cli, &root_fh, "orig.txt").await;
    assert_eq!(st, 0);
    let mut larg = Vec::new();
    push_opaque(&mut larg, &orig_fh);
    push_opaque(&mut larg, &root_fh);
    push_opaque(&mut larg, b"hard.txt");
    let lrep = cli.call(NFS_PROG, NFS_VERS, 15, &larg).await;
    let (acc, mut lcur) = parse_rpc_accepted(&lrep);
    assert_eq!(acc, 0, "NFSPROC3_LINK must be implemented");
    assert_eq!(lcur.read_u32::<BigEndian>().unwrap(), 0);

    let (st, hard_fh) = lookup_fh(&mut cli, &root_fh, "hard.txt").await;
    assert_eq!(st, 0);
    let mut rarg = Vec::new();
    push_opaque(&mut rarg, &hard_fh);
    rarg.write_u64::<BigEndian>(0).unwrap();
    rarg.write_u32::<BigEndian>(64).unwrap();
    let rrep = cli.call(NFS_PROG, NFS_VERS, 6, &rarg).await;
    let (_, mut rcur) = parse_rpc_accepted(&rrep);
    assert_eq!(rcur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut rcur);
    assert_eq!(rcur.read_u32::<BigEndian>().unwrap(), 16);
    let _eof = rcur.read_u32::<BigEndian>().unwrap();
    let dlen = rcur.read_u32::<BigEndian>().unwrap() as usize;
    let pos = rcur.position() as usize;
    assert_eq!(&rrep[pos..pos + dlen], b"hardlink_payload");

    // Duplicate target -> NFS3ERR_EXIST; directory source -> NFS3ERR_ISDIR
    let lrep2 = cli.call(NFS_PROG, NFS_VERS, 15, &larg).await;
    assert_eq!(parse_rpc_accepted(&lrep2).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_EXIST as u32);
    let (_, sub_fh) = lookup_fh(&mut cli, &root_fh, "subdir").await;
    let mut dlarg = Vec::new();
    push_opaque(&mut dlarg, &sub_fh);
    push_opaque(&mut dlarg, &root_fh);
    push_opaque(&mut dlarg, b"subdir_hard");
    let dlrep = cli.call(NFS_PROG, NFS_VERS, 15, &dlarg).await;
    assert_eq!(parse_rpc_accepted(&dlrep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_ISDIR as u32);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r3_create_exclusive_verifier_and_commit_overflow() {
    let root = make_temp_dir("excl_commit");
    let (addr, root_fh) = start_mirror(root.clone()).await;
    let mut cli = SimpleClient::connect(&addr).await;

    let make_excl = |verf: [u8; 8]| {
        let mut arg = Vec::new();
        push_opaque(&mut arg, &root_fh);
        push_opaque(&mut arg, b"excl.bin");
        arg.write_u32::<BigEndian>(2).unwrap();
        arg.extend_from_slice(&verf);
        arg
    };
    let (v1, v2) = ([1, 2, 3, 4, 5, 6, 7, 8], [9; 8]);

    let rep1 = cli.call(NFS_PROG, NFS_VERS, 8, &make_excl(v1)).await;
    let (_, mut c1) = parse_rpc_accepted(&rep1);
    assert_eq!(c1.read_u32::<BigEndian>().unwrap(), 0);
    assert_eq!(c1.read_u32::<BigEndian>().unwrap(), 1);
    let fh_len = c1.read_u32::<BigEndian>().unwrap() as usize;
    let p = c1.position() as usize;
    let fh1 = rep1[p..p + fh_len].to_vec();

    // Same verifier replay -> NFS3_OK & same FH
    let rep2 = cli.call(NFS_PROG, NFS_VERS, 8, &make_excl(v1)).await;
    let (_, mut c2) = parse_rpc_accepted(&rep2);
    assert_eq!(c2.read_u32::<BigEndian>().unwrap(), 0, "same createverf3 replay must succeed");
    assert_eq!(c2.read_u32::<BigEndian>().unwrap(), 1);
    let fh2_len = c2.read_u32::<BigEndian>().unwrap() as usize;
    let p2 = c2.position() as usize;
    assert_eq!(&rep2[p2..p2 + fh2_len], fh1.as_slice());

    // Different verifier -> NFS3ERR_EXIST
    let rep3 = cli.call(NFS_PROG, NFS_VERS, 8, &make_excl(v2)).await;
    assert_eq!(
        parse_rpc_accepted(&rep3).1.read_u32::<BigEndian>().unwrap(),
        nfsstat3::NFS3ERR_EXIST as u32,
        "different createverf3 must fail with NFS3ERR_EXIST"
    );

    // COMMIT with offset + count overflow -> NFS3ERR_FBIG or NFS3ERR_INVAL
    let mut carg = Vec::new();
    push_opaque(&mut carg, &fh1);
    carg.write_u64::<BigEndian>(u64::MAX - 10).unwrap();
    carg.write_u32::<BigEndian>(100).unwrap();
    let crep = cli.call(NFS_PROG, NFS_VERS, 21, &carg).await;
    let cstat = parse_rpc_accepted(&crep).1.read_u32::<BigEndian>().unwrap();
    assert!(
        cstat == nfsstat3::NFS3ERR_FBIG as u32 || cstat == nfsstat3::NFS3ERR_INVAL as u32,
        "COMMIT overflow must be rejected, got {cstat}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r3_readdir_notdir_unstable_mtime_and_same_dir_rename() {
    let root = make_temp_dir("dir_mtime");
    std::fs::write(root.join("reg.txt"), b"hello").unwrap();
    std::fs::write(root.join("old.txt"), b"x").unwrap();
    let (addr, root_fh) = start_mirror(root.clone()).await;
    let mut cli = SimpleClient::connect(&addr).await;
    let (st, reg_fh) = lookup_fh(&mut cli, &root_fh, "reg.txt").await;
    assert_eq!(st, 0);

    // 1. READDIR(16) and READDIRPLUS(17) on regular file with tiny count -> NFS3ERR_NOTDIR (20)
    let mut rdarg = Vec::new();
    push_opaque(&mut rdarg, &reg_fh);
    rdarg.write_u64::<BigEndian>(0).unwrap();
    rdarg.extend_from_slice(&[0u8; 8]);
    rdarg.write_u32::<BigEndian>(4).unwrap();
    let rdrep = cli.call(NFS_PROG, NFS_VERS, 16, &rdarg).await;
    assert_eq!(parse_rpc_accepted(&rdrep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_NOTDIR as u32);
    rdarg.write_u32::<BigEndian>(4).unwrap();
    let rdprep = cli.call(NFS_PROG, NFS_VERS, 17, &rdarg).await;
    assert_eq!(parse_rpc_accepted(&rdprep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_NOTDIR as u32);

    // 2. UNSTABLE same-size overwrite must advance after.mtime > before.mtime
    let mut warg = Vec::new();
    push_opaque(&mut warg, &reg_fh);
    warg.write_u64::<BigEndian>(0).unwrap();
    warg.write_u32::<BigEndian>(5).unwrap();
    warg.write_u32::<BigEndian>(0).unwrap(); // UNSTABLE
    push_opaque(&mut warg, b"world");
    let wrep = cli.call(NFS_PROG, NFS_VERS, 7, &warg).await;
    let (_, mut wcur) = parse_rpc_accepted(&wrep);
    assert_eq!(wcur.read_u32::<BigEndian>().unwrap(), 0);
    assert_eq!(wcur.read_u32::<BigEndian>().unwrap(), 1);
    let _bsize = wcur.read_u64::<BigEndian>().unwrap();
    let (b_sec, b_nsec) = (wcur.read_u32::<BigEndian>().unwrap(), wcur.read_u32::<BigEndian>().unwrap());
    let _bctime = wcur.read_u64::<BigEndian>().unwrap();
    assert_eq!(wcur.read_u32::<BigEndian>().unwrap(), 1);
    let a_pos = wcur.position() as usize;
    let a_sec = u32::from_be_bytes(wrep[a_pos + 68..a_pos + 72].try_into().unwrap());
    let a_nsec = u32::from_be_bytes(wrep[a_pos + 72..a_pos + 76].try_into().unwrap());
    assert!((a_sec, a_nsec) > (b_sec, b_nsec), "UNSTABLE mtime stalled: before=({b_sec},{b_nsec}) after=({a_sec},{a_nsec})");

    // 3. Same-dir RENAME refreshes READDIRPLUS snapshot
    let mut larg = Vec::new();
    push_opaque(&mut larg, &root_fh);
    larg.write_u64::<BigEndian>(0).unwrap();
    larg.extend_from_slice(&[0u8; 8]);
    larg.write_u32::<BigEndian>(8192).unwrap();
    larg.write_u32::<BigEndian>(32768).unwrap();
    let _ = cli.call(NFS_PROG, NFS_VERS, 17, &larg).await;
    let mut rnarg = Vec::new();
    push_opaque(&mut rnarg, &root_fh);
    push_opaque(&mut rnarg, b"old.txt");
    push_opaque(&mut rnarg, &root_fh);
    push_opaque(&mut rnarg, b"new.txt");
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 14, &rnarg).await).1.read_u32::<BigEndian>().unwrap(), 0);
    let list_rep = cli.call(NFS_PROG, NFS_VERS, 17, &larg).await;
    let raw = String::from_utf8_lossy(&list_rep);
    assert!(raw.contains("new.txt") && !raw.contains("old.txt"));

    let _ = std::fs::remove_dir_all(&root);
}
