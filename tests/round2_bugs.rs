mod common;

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::*;
use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{nfsstat3, sattr3, set_mode3};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfsserve_r2_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn start_mirror_server(root: PathBuf) -> (String, Vec<u8>) {
    let fs = MirrorFS::with_meta_ttl(root, Duration::ZERO);
    let root_fh = fs.id_to_fh(fs.root_dir()).data;
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    (addr, root_fh)
}

#[tokio::test]
async fn test_r2_portmap_getport_exact_and_dump() {
    let (fs, _) = MockFS::new(1, false);
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let port = listener.get_listen_port();
    let addr = format!("127.0.0.1:{port}");
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. Supported NFS v3 TCP -> returns actual port
    let mut arg = Vec::new();
    for w in [NFS_PROG, NFS_VERS, 6u32, 0u32] {
        arg.write_u32::<BigEndian>(w).unwrap();
    }
    let rep = cli.call(PMAP_PROG, PMAP_VERS, 3, &arg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), port as u32);

    // 2. Unsupported UDP (prot=17) or unsupported NLM prog (100021) MUST return 0!
    for (prog, vers, prot) in [(NFS_PROG, NFS_VERS, 17u32), (100021u32, 4u32, 6u32), (NFS_PROG, 4u32, 6u32)] {
        let mut bad = Vec::new();
        for w in [prog, vers, prot, 0u32] {
            bad.write_u32::<BigEndian>(w).unwrap();
        }
        let rep = cli.call(PMAP_PROG, PMAP_VERS, 3, &bad).await;
        let (acc, mut cur) = parse_rpc_accepted(&rep);
        assert_eq!(acc, 0);
        assert_eq!(
            cur.read_u32::<BigEndian>().unwrap(),
            0,
            "PMAPPROC_GETPORT must return 0 for unsupported ({prog}, {vers}, {prot})"
        );
    }

    // 3. PMAPPROC_DUMP (proc 4) must return list of registered TCP mappings
    let rep = cli.call(PMAP_PROG, PMAP_VERS, 4, &[]).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0, "PMAPPROC_DUMP must be implemented");
    let mut count = 0usize;
    while cur.read_u32::<BigEndian>().unwrap() != 0 {
        let _p = cur.read_u32::<BigEndian>().unwrap();
        let _v = cur.read_u32::<BigEndian>().unwrap();
        let prot = cur.read_u32::<BigEndian>().unwrap();
        let mport = cur.read_u32::<BigEndian>().unwrap();
        assert_eq!(prot, 6);
        assert_eq!(mport, port as u32);
        count += 1;
    }
    assert!(count >= 2, "expected NFS & MOUNT mappings in PMAPPROC_DUMP");
}

#[tokio::test]
async fn test_r2_fsstat_invarsec_setattr_nsec_and_read_write_bounds() {
    let (fs, _) = MockFS::new(2, false);
    let root_fh = fs.id_to_fh(1).data;
    let file_fh = fs.id_to_fh(10).data;
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. FSSTAT on ReadWrite MUST return invarsec == 0 (not u32::MAX!)
    let mut farg = Vec::new();
    push_opaque(&mut farg, &root_fh);
    let rep = cli.call(NFS_PROG, NFS_VERS, 18, &farg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut cur);
    for _ in 0..6 {
        let _ = cur.read_u64::<BigEndian>().unwrap();
    }
    let invarsec = cur.read_u32::<BigEndian>().unwrap();
    assert_eq!(invarsec, 0, "ReadWrite FSSTAT invarsec must be 0, got {invarsec}");

    // 2. SETATTR with invalid nseconds >= 1_000_000_000 MUST return NFS3ERR_INVAL
    let mut sarg = Vec::new();
    push_opaque(&mut sarg, &file_fh);
    for _ in 0..4 {
        sarg.write_u32::<BigEndian>(0).unwrap();
    }
    sarg.write_u32::<BigEndian>(2).unwrap(); // atime = SET_TO_CLIENT_TIME
    sarg.write_u32::<BigEndian>(1234).unwrap();
    sarg.write_u32::<BigEndian>(1_500_000_000).unwrap(); // INVALID nseconds!
    sarg.write_u32::<BigEndian>(0).unwrap(); // mtime DONT_CHANGE
    sarg.write_u32::<BigEndian>(0).unwrap(); // guard Void
    let rep = cli.call(NFS_PROG, NFS_VERS, 2, &sarg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(
        cur.read_u32::<BigEndian>().unwrap(),
        nfsstat3::NFS3ERR_INVAL as u32,
        "invalid nseconds must return NFS3ERR_INVAL"
    );

    // 3. WRITE with data.len() > count (RFC 1813 permits opaque >= count) writes exactly `count` bytes
    let mut warg = Vec::new();
    push_opaque(&mut warg, &file_fh);
    warg.write_u64::<BigEndian>(0).unwrap();
    warg.write_u32::<BigEndian>(4).unwrap(); // count = 4
    warg.write_u32::<BigEndian>(0).unwrap(); // UNSTABLE
    push_opaque(&mut warg, b"WXYZ_EXTRA"); // len = 10 >= 4
    let rep = cli.call(NFS_PROG, NFS_VERS, 7, &warg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0, "WRITE with data.len() > count must be accepted per RFC 1813");
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);

    // 4. WRITE with offset + count overflow MUST return NFS3ERR_FBIG / NFS3ERR_INVAL
    let mut ovf = Vec::new();
    push_opaque(&mut ovf, &file_fh);
    ovf.write_u64::<BigEndian>(u64::MAX - 2).unwrap();
    ovf.write_u32::<BigEndian>(8).unwrap();
    ovf.write_u32::<BigEndian>(0).unwrap();
    push_opaque(&mut ovf, b"12345678");
    let rep = cli.call(NFS_PROG, NFS_VERS, 7, &ovf).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    let st = cur.read_u32::<BigEndian>().unwrap();
    assert!(st == nfsstat3::NFS3ERR_FBIG as u32 || st == nfsstat3::NFS3ERR_INVAL as u32);
}

#[tokio::test]
async fn test_r2_mirrorfs_dot_dotdot_unchecked_no_trunc_mkdir_mode_and_symlink_nofollow() {
    let root = make_temp_dir("mirror_semantics");
    let outside = make_temp_dir("outside_target");
    let outside_file = outside.join("secret.txt");
    std::fs::write(&outside_file, b"keep_me").unwrap();
    std::fs::set_permissions(&outside_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&outside_file, root.join("escape_link")).unwrap();

    let (addr, root_fh) = start_mirror_server(root.clone()).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. MKDIR with mode 0o700 MUST apply mode!
    let mut mk = Vec::new();
    push_opaque(&mut mk, &root_fh);
    push_opaque(&mut mk, b"privdir");
    mk.write_u32::<BigEndian>(1).unwrap(); // mode = Some(0o700)
    mk.write_u32::<BigEndian>(0o700).unwrap();
    for _ in 0..5 {
        mk.write_u32::<BigEndian>(0).unwrap();
    }
    let rep = cli.call(NFS_PROG, NFS_VERS, 9, &mk).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    let actual_mode = std::fs::symlink_metadata(root.join("privdir")).unwrap().permissions().mode() & 0o777;
    assert_eq!(actual_mode, 0o700, "MKDIR must apply sattr3.mode");

    // 2. LOOKUP "." and ".." on subdir and root (root ".." clamped to root!)
    let mut lk_sub = Vec::new();
    push_opaque(&mut lk_sub, &root_fh);
    push_opaque(&mut lk_sub, b"privdir");
    let rep = cli.call(NFS_PROG, NFS_VERS, 3, &lk_sub).await;
    let (_, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    let sub_len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let sub_fh = rep[cur.position() as usize..cur.position() as usize + sub_len].to_vec();

    // LOOKUP(sub, ".") -> sub_fh; LOOKUP(sub, "..") -> root_fh; LOOKUP(root, "..") -> root_fh
    for (base_fh, name, expected_fh) in [(&sub_fh, b".".as_slice(), &sub_fh), (&sub_fh, b"..".as_slice(), &root_fh), (&root_fh, b"..".as_slice(), &root_fh)] {
        let mut lk = Vec::new();
        push_opaque(&mut lk, base_fh);
        push_opaque(&mut lk, name);
        let rep = cli.call(NFS_PROG, NFS_VERS, 3, &lk).await;
        let (acc, mut cur) = parse_rpc_accepted(&rep);
        assert_eq!(acc, 0);
        assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0, "LOOKUP({name:?}) must succeed");
        let fh_len = cur.read_u32::<BigEndian>().unwrap() as usize;
        let got_fh = &rep[cur.position() as usize..cur.position() as usize + fh_len];
        assert_eq!(got_fh, expected_fh.as_slice());
    }

    // 3. CREATE UNCHECKED on existing file with size=Void MUST NOT truncate existing content!
    std::fs::write(root.join("precious.txt"), b"DO_NOT_WIPE_ME").unwrap();
    let mut cr = Vec::new();
    push_opaque(&mut cr, &root_fh);
    push_opaque(&mut cr, b"precious.txt");
    cr.write_u32::<BigEndian>(0).unwrap(); // UNCHECKED
    for _ in 0..6 {
        cr.write_u32::<BigEndian>(0).unwrap(); // all sattr3 Void / DONT_CHANGE
    }
    let rep = cli.call(NFS_PROG, NFS_VERS, 8, &cr).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    assert_eq!(
        std::fs::read(root.join("precious.txt")).unwrap(),
        b"DO_NOT_WIPE_ME",
        "CREATE UNCHECKED without size must NOT truncate existing file!"
    );

    // 4. setattr on symlink MUST NOT follow symlink to mutate outside_file!
    let fs_direct = MirrorFS::with_meta_ttl(root.clone(), Duration::ZERO);
    let link_id = fs_direct.lookup(1, &b"escape_link".as_slice().into()).await.unwrap();
    let _ = fs_direct
        .setattr(
            link_id,
            sattr3 {
                mode: set_mode3::mode(0o777),
                ..Default::default()
            },
        )
        .await;
    let out_mode = std::fs::symlink_metadata(&outside_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(out_mode, 0o644, "setattr on symlink must NOT follow symlink to mutate external target!");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn test_r2_zero_length_fragment_dos_rejected() {
    let (fs, _) = MockFS::new(1, false);
    let listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });

    // Send 300 zero-length non-last fragments (0x0000_0000) -> server must close connection cleanly!
    let mut bad = SimpleClient::connect(&addr).await;
    let zero_frags = vec![0u8; 300 * 4];
    bad.send_raw_frame(&zero_frags).await;
    // Also send a valid NULL call after; connection MUST be closed (not answer or spin)
    let mut null_probe = Vec::new();
    for w in [0x8000_0028u32, 1, 0, 2, NFS_PROG, NFS_VERS, 0, 0, 0, 0, 0] {
        null_probe.write_u32::<BigEndian>(w).unwrap();
    }
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {}));
    // Verify server dropped the abusive connection by checking a fresh connection works immediately
    let mut good = SimpleClient::connect(&addr).await;
    let rep = good.call(NFS_PROG, NFS_VERS, 0, &[]).await;
    let (acc, _) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);

    // And abusive client must hit EOF (not reply)
    let mut stream = tokio::net::TcpStream::connect(&addr).await.unwrap();
    tokio::io::AsyncWriteExt::write_all(&mut stream, &zero_frags).await.unwrap();
    let mut buf = [0u8; 8];
    let rd = tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncReadExt::read(&mut stream, &mut buf))
        .await
        .expect("server spun on 0-byte fragments instead of closing abusive peer!");
    assert!(matches!(rd, Ok(0) | Err(_)), "expected server to close connection on 300 empty fragments, got {rd:?}");
}
