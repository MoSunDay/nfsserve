mod common;

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::{
    parse_rpc_accepted, push_opaque, skip_post_op_attr, MockFS, SimpleClient, MNT_PROG, MNT_VERS, NFS_PROG, NFS_VERS,
};
use nfsserve::fs_util::path_setattr;
use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{nfsstat3, sattr3, set_mode3, set_size3};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("nfsserve_r7_{tag}_{}_{}", std::process::id(), n));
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

#[tokio::test]
async fn test_r7_dirfd_confinement_fsstat_real_and_symlink_path_max() {
    let root = make_temp_dir("dirfd_fsstat");
    let ext = make_temp_dir("dirfd_ext");
    std::fs::write(ext.join("victim.txt"), b"DO_NOT_DELETE").unwrap();
    std::fs::create_dir(root.join("sub")).unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. FSSTAT on MirrorFS MUST report real statvfs metrics (not hardcoded identical 1 TiB tbytes == fbytes == abytes)
    let mut farg = Vec::new();
    push_opaque(&mut farg, &root_fh);
    let frep = cli.call(NFS_PROG, NFS_VERS, 18, &farg).await;
    let (acc, mut cur) = parse_rpc_accepted(&frep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut cur);
    let tbytes = cur.read_u64::<BigEndian>().unwrap();
    let fbytes = cur.read_u64::<BigEndian>().unwrap();
    let abytes = cur.read_u64::<BigEndian>().unwrap();
    let dummy_1tb: u64 = 1024 * 1024 * 1024 * 1024;
    assert!(
        !(tbytes == dummy_1tb && fbytes == dummy_1tb && abytes == dummy_1tb),
        "MirrorFS::fsstat returned hardcoded dummy 1 TiB instead of real statvfs!"
    );

    // 2. SYMLINK target > PATH_MAX (4096) -> NFS3ERR_NAMETOOLONG (63)
    let mut sarg = Vec::new();
    push_opaque(&mut sarg, &root_fh);
    push_opaque(&mut sarg, b"long_sym");
    for _ in 0..6 {
        sarg.write_u32::<BigEndian>(0).unwrap();
    }
    push_opaque(&mut sarg, &vec![b'a'; 4200]);
    let sstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 10, &sarg).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(
        sstat,
        nfsstat3::NFS3ERR_NAMETOOLONG as u32,
        "SYMLINK > 4096 bytes must return NAMETOOLONG(63), got {sstat}"
    );

    // 3. Ancestor symlink swap blocked for REMOVE / MKDIR / SYMLINK without touching external dir
    let (st, sub_fh) = lookup_fh(&mut cli, &root_fh, b"sub").await;
    assert_eq!(st, 0);
    std::fs::remove_dir(root.join("sub")).unwrap();
    symlink(&ext, root.join("sub")).unwrap();
    let mut rarg = Vec::new();
    push_opaque(&mut rarg, &sub_fh);
    push_opaque(&mut rarg, b"victim.txt");
    let rstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 12, &rarg).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_ne!(rstat, 0, "REMOVE escaped through swapped ancestor symlink!");
    assert!(ext.join("victim.txt").exists(), "External victim file was deleted!");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&ext);
}

#[tokio::test]
async fn test_r7_vanished_subtree_invalidation_and_exclusive_verf_clear() {
    let root = make_temp_dir("subtree_excl");
    std::fs::create_dir(root.join("d")).unwrap();
    std::fs::write(root.join("d/child.txt"), b"hello").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_millis(80)).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. Warm d, then wait > 80ms so d expires while re-warming d/child.txt into hot_attrs + fd_cache
    let (_, d_fh) = lookup_fh(&mut cli, &root_fh, b"d").await;
    let (_, c_fh) = lookup_fh(&mut cli, &d_fh, b"child.txt").await;
    tokio::time::sleep(Duration::from_millis(95)).await;
    let mut read_arg = Vec::new();
    push_opaque(&mut read_arg, &c_fh);
    read_arg.write_u64::<BigEndian>(0).unwrap();
    read_arg.write_u32::<BigEndian>(16).unwrap();
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 6, &read_arg).await).1.read_u32::<BigEndian>().unwrap(), 0);

    // Externally delete d -> GETATTR(d) triggers apply_stat -> delete_entry(d) MUST also invalidate child's hot_attrs!
    std::fs::remove_dir_all(root.join("d")).unwrap();
    let mut dga = Vec::new();
    push_opaque(&mut dga, &d_fh);
    let _ = cli.call(NFS_PROG, NFS_VERS, 1, &dga).await;

    // Immediately GETATTR(child_fh) (within child's 80ms hot_attrs TTL) -> MUST fail with NOENT, not return cached OK!
    let mut cga = Vec::new();
    push_opaque(&mut cga, &c_fh);
    let cstat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 1, &cga).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(
        cstat,
        nfsstat3::NFS3ERR_NOENT as u32,
        "Vanished directory's child stayed live in hot_attrs after refresh_stat_sync!"
    );

    // 2. CREATE EXCLUSIVE(verf) -> SETATTR clears exclusive_verf -> duplicate EXCLUSIVE(same verf, new XID) -> EXIST!
    let verf = [0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4];
    let mut carg = Vec::new();
    push_opaque(&mut carg, &root_fh);
    push_opaque(&mut carg, b"excl.txt");
    carg.write_u32::<BigEndian>(2).unwrap(); // EXCLUSIVE
    carg.extend_from_slice(&verf);
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 8, &carg).await).1.read_u32::<BigEndian>().unwrap(), 0);

    let (_, ex_fh) = lookup_fh(&mut cli, &root_fh, b"excl.txt").await;
    let mut sa = Vec::new();
    push_opaque(&mut sa, &ex_fh);
    sa.write_u32::<BigEndian>(1).unwrap();
    sa.write_u32::<BigEndian>(0o640).unwrap();
    for _ in 0..6 {
        sa.write_u32::<BigEndian>(0).unwrap();
    }
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 2, &sa).await).1.read_u32::<BigEndian>().unwrap(), 0);

    let c2stat = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 8, &carg).await)
        .1
        .read_u32::<BigEndian>()
        .unwrap();
    assert_eq!(
        c2stat,
        nfsstat3::NFS3ERR_EXIST as u32,
        "CREATE EXCLUSIVE verifier was NOT cleared after SETATTR (got {c2stat})"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r7_mknod_notsupp_access_mode_and_setattr_atomic() {
    let root = make_temp_dir("mknod_access");
    std::fs::write(root.join("plain.txt"), b"0123456789").unwrap();
    std::fs::set_permissions(root.join("plain.txt"), std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(root.join("ro.txt"), b"readonly").unwrap();
    std::fs::set_permissions(root.join("ro.txt"), std::fs::Permissions::from_mode(0o444)).unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. NFSPROC3_MKNOD (proc 11) on RW MirrorFS -> accept_stat=0, nfsstat3=NFS3ERR_NOTSUPP (10004)
    let mut marg = Vec::new();
    push_opaque(&mut marg, &root_fh);
    push_opaque(&mut marg, b"dev_fifo");
    marg.write_u32::<BigEndian>(7).unwrap(); // NF3FIFO
    for _ in 0..6 {
        marg.write_u32::<BigEndian>(0).unwrap();
    }
    let mrep = cli.call(NFS_PROG, NFS_VERS, 11, &marg).await;
    let (macc, mut mcur) = parse_rpc_accepted(&mrep);
    assert_eq!(macc, 0, "NFSPROC3_MKNOD must be accepted (not PROC_UNAVAIL={macc})");
    assert_eq!(mcur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_NOTSUPP as u32);

    // 2. NFSPROC3_MKNOD on RO VFS -> NFS3ERR_ROFS (30)
    let (ro_fs, _) = MockFS::new(1, true);
    let ro_fh = ro_fs.id_to_fh(1).data;
    let ro_listener = NFSTcpListener::bind("127.0.0.1:0", ro_fs).await.unwrap();
    let ro_addr = format!("127.0.0.1:{}", ro_listener.get_listen_port());
    tokio::spawn(async move { let _ = ro_listener.handle_forever().await; });
    let mut ro_cli = SimpleClient::connect(&ro_addr).await;
    let mut ro_marg = Vec::new();
    push_opaque(&mut ro_marg, &ro_fh);
    push_opaque(&mut ro_marg, b"dev_fifo");
    ro_marg.write_u32::<BigEndian>(7).unwrap();
    for _ in 0..6 { ro_marg.write_u32::<BigEndian>(0).unwrap(); }
    let ro_rep = ro_cli.call(NFS_PROG, NFS_VERS, 11, &ro_marg).await;
    let (racc, mut rcur) = parse_rpc_accepted(&ro_rep);
    assert_eq!(racc, 0);
    assert_eq!(rcur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_ROFS as u32);

    // 3. ACCESS respects Unix mode bits: 0o644 has NO EXECUTE(0x20); 0o444 has NO MODIFY(0x04)/EXTEND(0x08)
    let (_, plain_fh) = lookup_fh(&mut cli, &root_fh, b"plain.txt").await;
    let mut a1 = Vec::new();
    push_opaque(&mut a1, &plain_fh);
    a1.write_u32::<BigEndian>(0x3F).unwrap();
    let r1 = cli.call(NFS_PROG, NFS_VERS, 4, &a1).await;
    let (_, mut c1) = parse_rpc_accepted(&r1);
    assert_eq!(c1.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut c1);
    let b1 = c1.read_u32::<BigEndian>().unwrap();
    assert_eq!(b1 & 0x20, 0, "ACCESS granted EXECUTE on 0o644 regular file: {b1:#x}");

    let (_, ro_file_fh) = lookup_fh(&mut cli, &root_fh, b"ro.txt").await;
    let mut a2 = Vec::new();
    push_opaque(&mut a2, &ro_file_fh);
    a2.write_u32::<BigEndian>(0x3F).unwrap();
    let r2 = cli.call(NFS_PROG, NFS_VERS, 4, &a2).await;
    let (_, mut c2) = parse_rpc_accepted(&r2);
    assert_eq!(c2.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut c2);
    let b2 = c2.read_u32::<BigEndian>().unwrap();
    assert_eq!(b2 & (0x04 | 0x08), 0, "ACCESS granted MODIFY/EXTEND on 0o444 file: {b2:#x}");

    // 4. Atomic SETATTR(mode=0o444, size=4) succeeds and applies both cleanly
    path_setattr(
        &root.join("plain.txt"),
        &sattr3 { mode: set_mode3::mode(0o444), size: set_size3::size(4), ..Default::default() },
    )
    .await
    .unwrap();
    let md = std::fs::symlink_metadata(root.join("plain.txt")).unwrap();
    assert_eq!(md.len(), 4);
    assert_eq!(md.permissions().mode() & 0o777, 0o444);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r7_xdr_nonzero_padding_trailing_garbage_and_drc_clean() {
    let root = make_temp_dir("xdr_strict");
    std::fs::write(root.join("a"), b"hello").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. Non-zero XDR opaque padding on LOOKUP("a") -> GARBAGE_ARGS (4)
    let mut bad_pad = Vec::new();
    push_opaque(&mut bad_pad, &root_fh);
    bad_pad.write_u32::<BigEndian>(1).unwrap();
    bad_pad.extend_from_slice(&[b'a', 0xFF, 0x00, 0x00]); // non-zero padding byte!
    let (acc1, _) = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 3, &bad_pad).await);
    assert_eq!(acc1, 4, "Non-zero XDR padding must be rejected with GARBAGE_ARGS(4), got {acc1}");

    // 2. Trailing unconsumed garbage bytes after GETATTR args -> GARBAGE_ARGS (4)
    let mut trail = Vec::new();
    push_opaque(&mut trail, &root_fh);
    trail.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let (acc2, _) = parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 1, &trail).await);
    assert_eq!(acc2, 4, "Trailing RPC arg garbage must be rejected with GARBAGE_ARGS(4), got {acc2}");

    // 3. Malformed WRITE (opaque_len < count) MUST NOT pollute DRC for same XID!
    let (_, f_fh) = lookup_fh(&mut cli, &root_fh, b"a").await;
    let mut bad_w = Vec::new();
    push_opaque(&mut bad_w, &f_fh);
    bad_w.write_u64::<BigEndian>(0).unwrap();
    bad_w.write_u32::<BigEndian>(100).unwrap(); // count=100 > opaque_len=4
    bad_w.write_u32::<BigEndian>(0).unwrap();
    push_opaque(&mut bad_w, b"tiny");
    let (wacc1, _) = parse_rpc_accepted(&cli.call_with_xid(0x7777, 2, NFS_PROG, NFS_VERS, 7, &bad_w).await);
    assert_eq!(wacc1, 4);

    let mut good_w = Vec::new();
    push_opaque(&mut good_w, &f_fh);
    good_w.write_u64::<BigEndian>(0).unwrap();
    good_w.write_u32::<BigEndian>(2).unwrap();
    good_w.write_u32::<BigEndian>(0).unwrap();
    push_opaque(&mut good_w, b"OK");
    let wrep2 = cli.call_with_xid(0x7777, 2, NFS_PROG, NFS_VERS, 7, &good_w).await;
    let (wacc2, mut wcur2) = parse_rpc_accepted(&wrep2);
    assert_eq!(wacc2, 0, "Malformed WRITE polluted DRC and blocked valid retry on same XID!");
    assert_eq!(wcur2.read_u32::<BigEndian>().unwrap(), 0);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r7_export_name_sanitization() {
    let (fs, _) = MockFS::new(1, false);
    let mut listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    listener.with_export_name("/a/../etc//sub\0x");
    listener.with_max_connections(4);
    listener.with_max_connections_per_ip(1);
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    let mut cli = SimpleClient::connect(&addr).await;

    let rep = cli.call(MNT_PROG, MNT_VERS, 5, &[]).await; // MOUNTPROC3_EXPORT
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 1);
    let len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let pos = cur.position() as usize;
    let exported = std::str::from_utf8(&rep[pos..pos + len]).unwrap();
    assert!(
        !exported.contains("..") && !exported.contains('\0') && !exported.contains("//"),
        "Export name was not sanitized: {exported:?}"
    );

    // 2nd concurrent connection from same 127.0.0.1 must be immediately closed by per-IP cap (1)
    let mut extra = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_millis(500), tokio::io::AsyncReadExt::read(&mut extra, &mut buf))
        .await
        .expect("Per-IP cap did not close excess connection from same IP!")
        .unwrap();
    assert_eq!(n, 0, "expected immediate EOF when per-IP cap exceeded");

    // Dropping 1st connection releases per-IP slot -> 3rd succeeds
    drop(cli);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut cli3 = SimpleClient::connect(&addr).await;
    assert_eq!(parse_rpc_accepted(&cli3.call(NFS_PROG, NFS_VERS, 0, &[]).await).0, 0);
}
