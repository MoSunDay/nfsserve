mod common;

use std::io::Cursor;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::{parse_rpc_accepted, push_opaque, MockFS, SimpleClient, MNT_PROG, MNT_VERS, NFS_PROG, NFS_VERS};
use nfsserve::fs_util::path_setattr;
use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{nfsstat3, sattr3, set_mode3, set_size3};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("nfsserve_r6_{tag}_{}_{}", std::process::id(), n));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_mirror(root: PathBuf, ttl: Duration) -> (String, Vec<u8>) {
    let fs = MirrorFS::with_meta_ttl(root, ttl);
    let root_fh = fs.id_to_fh(fs.root_dir()).data;
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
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
    if status != 0 {
        return (status, Vec::new());
    }
    let len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let pos = cur.position() as usize;
    (0, rep[pos..pos + len].to_vec())
}

async fn send_custom_auth_call(
    cli: &mut SimpleClient,
    xid: u32,
    cred_flavor: u32,
    cred_body: &[u8],
    verf_flavor: u32,
    verf_body: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    for w in [xid, 0, 2, NFS_PROG, NFS_VERS, 0, cred_flavor] {
        body.extend_from_slice(&w.to_be_bytes());
    }
    push_opaque(&mut body, cred_body);
    body.extend_from_slice(&verf_flavor.to_be_bytes());
    push_opaque(&mut body, verf_body);
    body.extend_from_slice(payload);
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(0x8000_0000u32 | (body.len() as u32)).to_be_bytes());
    frame.extend_from_slice(&body);
    cli.send_raw_frame(&frame).await;
    cli.read_record().await
}

fn parse_rpc_denied_auth_stat(reply: &[u8]) -> (u32, u32, u32) {
    let mut cur = Cursor::new(reply);
    let _xid = cur.read_u32::<BigEndian>().unwrap();
    let mtype = cur.read_u32::<BigEndian>().unwrap();
    assert_eq!(mtype, 1);
    let rstat = cur.read_u32::<BigEndian>().unwrap();
    if rstat == 1 {
        let rej = cur.read_u32::<BigEndian>().unwrap();
        let astat = cur.read_u32::<BigEndian>().unwrap();
        (rstat, rej, astat)
    } else {
        (rstat, 0, 0)
    }
}

#[tokio::test]
async fn test_r6_fh_no_oracle_no_forgery_and_write_verf_isolated() {
    let root = make_temp_dir("fh_oracle");
    std::fs::write(root.join("a.txt"), b"hello").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. Binary-search oracle check: gen=1 (< secret) and gen=u64::MAX (> secret) MUST return IDENTICAL status
    let mut fh_low = vec![0u8; 16];
    fh_low[0..8].copy_from_slice(&1u64.to_le_bytes());
    fh_low[8..16].copy_from_slice(&1u64.to_le_bytes());
    let mut fh_high = vec![0u8; 16];
    fh_high[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
    fh_high[8..16].copy_from_slice(&1u64.to_le_bytes());

    let mut a1 = Vec::new();
    push_opaque(&mut a1, &fh_low);
    let st_low = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 1, &a1).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    let mut a2 = Vec::new();
    push_opaque(&mut a2, &fh_high);
    let st_high = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 1, &a2).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(
        st_low, st_high,
        "Filehandle generation < vs > oracle leaked: low={st_low} vs high={st_high}"
    );

    // 2. Forgery check: replacing fileid inside root_fh (1 -> 2) MUST be rejected by per-handle MAC!
    let (lst, file_fh) = lookup_fh(&mut cli, &root_fh, b"a.txt").await;
    assert_eq!(lst, 0);
    let mut forged = root_fh.clone();
    forged[8..16].copy_from_slice(&file_fh[8..16]);
    let mut farg = Vec::new();
    push_opaque(&mut farg, &forged);
    let fstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 1, &farg).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_ne!(fstat, 0, "Forged filehandle reusing root_fh prefix with swapped fileid succeeded!");

    // 3. WRITE verifier MUST NOT expose root_fh prefix bytes
    let mut warg = Vec::new();
    push_opaque(&mut warg, &file_fh);
    warg.write_u64::<BigEndian>(0).unwrap();
    warg.write_u32::<BigEndian>(1).unwrap();
    warg.write_u32::<BigEndian>(0).unwrap();
    push_opaque(&mut warg, b"X");
    let wrep = cli.call(NFS_PROG, NFS_VERS, 7, &warg).await;
    assert_ne!(
        &wrep[wrep.len() - 8..],
        &root_fh[0..8],
        "WRITE verifier leaked filehandle secret prefix!"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r6_rpc_auth_null_verf_and_auth_unix_strict() {
    let (fs, _) = MockFS::new(1, false);
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. AUTH_NULL with non-empty credential body -> MSG_DENIED / AUTH_ERROR / AUTH_BADCRED (1)
    let r1 = send_custom_auth_call(&mut cli, 101, 0, b"smuggled", 0, &[], &[]).await;
    assert_eq!(
        parse_rpc_denied_auth_stat(&r1),
        (1, 1, 1),
        "Non-empty AUTH_NULL cred must be rejected with AUTH_BADCRED"
    );

    // 2. Non-AUTH_NULL verifier flavor -> MSG_DENIED / AUTH_ERROR / AUTH_BADVERF (3)
    let r2 = send_custom_auth_call(&mut cli, 102, 0, &[], 1, &[0, 0, 0, 1], &[]).await;
    assert_eq!(
        parse_rpc_denied_auth_stat(&r2),
        (1, 1, 3),
        "Non-AUTH_NULL verifier must be rejected with AUTH_BADVERF"
    );

    // 3. AUTH_UNIX with trailing garbage bytes -> AUTH_BADCRED (1)
    let mut unix_cred = Vec::new();
    for w in [0u32, 0, 1000, 1000, 0, 0xDEAD_BEEF] {
        unix_cred.extend_from_slice(&w.to_be_bytes());
    }
    let r3 = send_custom_auth_call(&mut cli, 103, 1, &unix_cred, 0, &[], &[]).await;
    assert_eq!(
        parse_rpc_denied_auth_stat(&r3),
        (1, 1, 1),
        "AUTH_UNIX with trailing garbage must be rejected with AUTH_BADCRED"
    );
}

#[tokio::test]
async fn test_r6_mount_bounds_readdirplus_cookieverf_pathconf_and_commit() {
    let root = make_temp_dir("proto_bounds");
    std::fs::create_dir(root.join(" lead_space ")).unwrap();
    std::fs::write(root.join("f1.txt"), b"1").unwrap();
    std::fs::write(root.join("f2.txt"), b"2").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. MOUNT path > MNTPATHLEN (1024) -> MNT3ERR_NAMETOOLONG (63)
    let mut long_mnt = Vec::new();
    let mut p = vec![b'/'];
    p.extend(std::iter::repeat_n(b'a', 1100));
    push_opaque(&mut long_mnt, &p);
    let mstat = parse_rpc_accepted(&cli.call(MNT_PROG, MNT_VERS, 1, &long_mnt).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(mstat, 63, "MOUNT path > 1024 must return MNT3ERR_NAMETOOLONG(63), got {mstat}");

    // 2. MOUNT directory with leading/trailing spaces must NOT be mangled by .trim()
    let mut sp_mnt = Vec::new();
    push_opaque(&mut sp_mnt, b"/ lead_space ");
    let sstat = parse_rpc_accepted(&cli.call(MNT_PROG, MNT_VERS, 1, &sp_mnt).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(sstat, 0, "MOUNT must preserve legitimate directory spaces, got {sstat}");

    // 3. READDIRPLUS with non-zero cookie and mismatched cookieverf -> NFS3ERR_BAD_COOKIE (10003)
    let mut rp = Vec::new();
    push_opaque(&mut rp, &root_fh);
    rp.write_u64::<BigEndian>(2).unwrap();
    rp.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    rp.write_u32::<BigEndian>(4096).unwrap();
    rp.write_u32::<BigEndian>(8192).unwrap();
    let rp_stat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 17, &rp).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(
        rp_stat,
        nfsstat3::NFS3ERR_BAD_COOKIE as u32,
        "READDIRPLUS stale cookieverf must return NFS3ERR_BAD_COOKIE, got {rp_stat}"
    );

    // 4. PATHCONF must report name_max == 255 (matching NAME_MAX enforcement)
    let mut parg = Vec::new();
    push_opaque(&mut parg, &root_fh);
    let prep = cli.call(NFS_PROG, NFS_VERS, 20, &parg).await;
    let (_, mut pcur) = parse_rpc_accepted(&prep);
    assert_eq!(pcur.read_u32::<BigEndian>().unwrap(), 0);
    if pcur.read_u32::<BigEndian>().unwrap() == 1 {
        pcur.set_position(pcur.position() + 84);
    }
    let _linkmax = pcur.read_u32::<BigEndian>().unwrap();
    let name_max = pcur.read_u32::<BigEndian>().unwrap();
    assert_eq!(name_max, 255, "PATHCONF name_max must be 255, got {name_max}");

    // 5. COMMIT with offset > i64::MAX and count == 0 -> NFS3ERR_FBIG (27)
    let (_, f_fh) = lookup_fh(&mut cli, &root_fh, b"f1.txt").await;
    let mut carg = Vec::new();
    push_opaque(&mut carg, &f_fh);
    carg.write_u64::<BigEndian>((i64::MAX as u64) + 1).unwrap();
    carg.write_u32::<BigEndian>(0).unwrap();
    let cstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 21, &carg).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(cstat, nfsstat3::NFS3ERR_FBIG as u32, "COMMIT offset > i64::MAX must return FBIG");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r6_mirrorfs_fifo_nonblock_delete_orphan_and_setattr_errors() {
    let root = make_temp_dir("fifo_orphan");
    let fifo_path = root.join("trap.fifo");
    assert!(Command::new("mkfifo").arg(&fifo_path).status().unwrap().success());
    std::fs::create_dir(root.join("d")).unwrap();
    std::fs::write(root.join("d/child.txt"), b"data").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. READ on FIFO MUST return NFS3ERR_INVAL immediately (never block Tokio worker thread!)
    let (fst, fifo_fh) = lookup_fh(&mut cli, &root_fh, b"trap.fifo").await;
    assert_eq!(fst, 0);
    let mut rarg = Vec::new();
    push_opaque(&mut rarg, &fifo_fh);
    rarg.write_u64::<BigEndian>(0).unwrap();
    rarg.write_u32::<BigEndian>(16).unwrap();
    let rrep = tokio::time::timeout(Duration::from_millis(500), cli.call(NFS_PROG, NFS_VERS, 6, &rarg))
        .await
        .expect("FIFO READ hung Tokio worker thread!");
    let rstat = parse_rpc_accepted(&rrep).1.read_u32::<BigEndian>().unwrap();
    assert_eq!(rstat, nfsstat3::NFS3ERR_INVAL as u32);

    // 1b. path_setattr on FIFO MUST return NFS3ERR_INVAL immediately (no blocking!)
    let fifo_sa = tokio::time::timeout(
        Duration::from_millis(500),
        path_setattr(&fifo_path, &sattr3 { mode: set_mode3::mode(0o600), ..Default::default() }),
    )
    .await
    .expect("FIFO path_setattr hung Tokio worker thread!");
    assert!(matches!(fifo_sa, Err(nfsstat3::NFS3ERR_INVAL)), "FIFO path_setattr must return INVAL, got {fifo_sa:?}");

    // 2. path_setattr on missing path with mode only MUST return NFS3ERR_NOENT (never swallow!)
    let missing = root.join("does_not_exist");
    let res_missing = path_setattr(&missing, &sattr3 { mode: set_mode3::mode(0o644), ..Default::default() }).await;
    assert!(
        matches!(res_missing, Err(nfsstat3::NFS3ERR_NOENT)),
        "path_setattr swallowed ENOENT: {res_missing:?}"
    );

    // 3. path_setattr with size > i64::MAX MUST return NFS3ERR_FBIG
    let res_fbig = path_setattr(
        &root.join("d/child.txt"),
        &sattr3 { size: set_size3::size((i64::MAX as u64) + 1), ..Default::default() },
    )
    .await;
    assert!(
        matches!(res_fbig, Err(nfsstat3::NFS3ERR_FBIG)),
        "path_setattr size > i64::MAX must return FBIG, got {res_fbig:?}"
    );

    // 4. Orphan subtree check: lookup d and d/child.txt WITHOUT readdir(d), remove d externally -> child FH must fail!
    let (dst, d_fh) = lookup_fh(&mut cli, &root_fh, b"d").await;
    assert_eq!(dst, 0);
    let (cst, child_fh) = lookup_fh(&mut cli, &d_fh, b"child.txt").await;
    assert_eq!(cst, 0);
    std::fs::remove_dir_all(root.join("d")).unwrap();
    std::fs::create_dir(root.join("d")).unwrap();
    std::fs::write(root.join("d/child.txt"), b"recreated").unwrap();
    // Swap d to symlink -> GETATTR on d_fh triggers delete_entry(d)
    std::fs::remove_dir_all(root.join("d")).unwrap();
    symlink("/tmp", root.join("d")).unwrap();
    let mut dga = Vec::new();
    push_opaque(&mut dga, &d_fh);
    let _ = cli.call(NFS_PROG, NFS_VERS, 1, &dga).await;
    // Recreate normal dir/child to verify old child_fh was purged (not orphaned in FSMap!)
    std::fs::remove_file(root.join("d")).unwrap();
    std::fs::create_dir(root.join("d")).unwrap();
    std::fs::write(root.join("d/child.txt"), b"new_secret").unwrap();
    let mut cga = Vec::new();
    push_opaque(&mut cga, &child_fh);
    let cstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 1, &cga).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_ne!(cstat, 0, "Stale child_fh survived parent delete_entry (orphan leak)!");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r6_tcp_idle_connection_reclaimed() {
    let (fs, _) = MockFS::new(1, false);
    let mut listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    listener.with_max_connections(1);
    listener.with_io_timeouts(Duration::from_millis(120), Duration::from_millis(200));
    listener.with_idle_timeout(Duration::from_millis(120));
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });

    // Open 1 idle connection sending 0 bytes: must be reclaimed by idle timeout so a legitimate client succeeds!
    let mut idle = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut buf = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_millis(500), tokio::io::AsyncReadExt::read(&mut idle, &mut buf))
        .await
        .expect("0-byte idle connection was NEVER closed (idle connection exhaustion DoS)!")
        .unwrap();
    assert_eq!(closed, 0, "expected EOF on idle connection");

    // Permit must now be freed for a legitimate client
    let mut legit = SimpleClient::connect(&addr).await;
    assert_eq!(parse_rpc_accepted(&legit.call(NFS_PROG, NFS_VERS, 0, &[]).await).0, 0);
}
