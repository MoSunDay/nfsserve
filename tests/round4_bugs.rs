mod common;

use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::*;
use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{ftype3, nfsstat3};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfsserve_r4_{tag}_{}", std::process::id()));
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

async fn lookup_fh(cli: &mut SimpleClient, dir_fh: &[u8], name: &str) -> (u32, Vec<u8>) {
    let mut arg = Vec::new();
    push_opaque(&mut arg, dir_fh);
    push_opaque(&mut arg, name.as_bytes());
    let rep = cli.call(NFS_PROG, NFS_VERS, 3, &arg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    let status = cur.read_u32::<BigEndian>().unwrap();
    if status != 0 { return (status, Vec::new()); }
    let len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let pos = cur.position() as usize;
    (0, rep[pos..pos + len].to_vec())
}

fn push_sattr_size(buf: &mut Vec<u8>, size: Option<u64>, mode: Option<u32>, bad_mtime_nsec: Option<u32>) {
    match mode {
        Some(m) => { buf.write_u32::<BigEndian>(1).unwrap(); buf.write_u32::<BigEndian>(m).unwrap(); }
        None => buf.write_u32::<BigEndian>(0).unwrap(),
    }
    buf.write_u32::<BigEndian>(0).unwrap(); // uid
    buf.write_u32::<BigEndian>(0).unwrap(); // gid
    match size {
        Some(sz) => { buf.write_u32::<BigEndian>(1).unwrap(); buf.write_u64::<BigEndian>(sz).unwrap(); }
        None => buf.write_u32::<BigEndian>(0).unwrap(),
    }
    buf.write_u32::<BigEndian>(0).unwrap(); // atime DONT_CHANGE
    match bad_mtime_nsec {
        Some(ns) => {
            buf.write_u32::<BigEndian>(2).unwrap(); // SET_TO_CLIENT_TIME
            buf.write_u32::<BigEndian>(1000).unwrap();
            buf.write_u32::<BigEndian>(ns).unwrap();
        }
        None => buf.write_u32::<BigEndian>(0).unwrap(),
    }
}

fn find_readdirplus_entry_attr(rep: &[u8], target: &str) -> Option<(u32, u64)> {
    let (acc, mut cur) = parse_rpc_accepted(rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut cur);
    cur.set_position(cur.position() + 8); // cookieverf
    while cur.read_u32::<BigEndian>().unwrap() != 0 {
        let _fid = cur.read_u64::<BigEndian>().unwrap();
        let nlen = cur.read_u32::<BigEndian>().unwrap() as usize;
        let pos = cur.position() as usize;
        let name = std::str::from_utf8(&rep[pos..pos + nlen]).unwrap_or("");
        let pad = (4 - (nlen & 3)) & 3;
        cur.set_position((pos + nlen + pad) as u64);
        let _cookie = cur.read_u64::<BigEndian>().unwrap();
        let has_attr = cur.read_u32::<BigEndian>().unwrap();
        let (mut mode, mut size) = (0u32, 0u64);
        if has_attr != 0 {
            let ap = cur.position() as usize;
            mode = u32::from_be_bytes(rep[ap + 4..ap + 8].try_into().unwrap());
            size = u64::from_be_bytes(rep[ap + 20..ap + 28].try_into().unwrap());
            cur.set_position((ap + 84) as u64);
        }
        let has_fh = cur.read_u32::<BigEndian>().unwrap();
        if has_fh != 0 {
            let flen = cur.read_u32::<BigEndian>().unwrap() as usize;
            let fpad = (4 - (flen & 3)) & 3;
            cur.set_position(cur.position() + (flen + fpad) as u64);
        }
        if name == target {
            return Some((mode, size));
        }
    }
    None
}

#[tokio::test]
async fn test_r4_create_unchecked_and_commit_symlink_escape_blocked() {
    let root = make_temp_dir("sym_create_commit");
    let secret = std::env::temp_dir().join(format!("nfsserve_r4_secret_{}.txt", std::process::id()));
    std::fs::write(&secret, b"HOST_SECRET_12345").unwrap();
    symlink(&secret, root.join("esc_link")).unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_secs(60)).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. CREATE UNCHECKED with size=0 on existing symlink MUST NOT truncate host file!
    let mut carg = Vec::new();
    push_opaque(&mut carg, &root_fh);
    push_opaque(&mut carg, b"esc_link");
    carg.write_u32::<BigEndian>(0).unwrap(); // UNCHECKED
    push_sattr_size(&mut carg, Some(0), None, None);
    let crep = cli.call(NFS_PROG, NFS_VERS, 8, &carg).await;
    let cstat = parse_rpc_accepted(&crep).1.read_u32::<BigEndian>().unwrap();
    assert_ne!(cstat, 0, "CREATE UNCHECKED on symlink must fail, not follow symlink!");
    assert_eq!(std::fs::read(&secret).unwrap(), b"HOST_SECRET_12345", "host secret was truncated via symlink!");

    // 2. COMMIT on symlink FH -> NFS3ERR_INVAL; COMMIT on dir FH -> NFS3ERR_ISDIR
    let (st, link_fh) = lookup_fh(&mut cli, &root_fh, "esc_link").await;
    assert_eq!(st, 0);
    let mut cm1 = Vec::new();
    push_opaque(&mut cm1, &link_fh);
    cm1.write_u64::<BigEndian>(0).unwrap();
    cm1.write_u32::<BigEndian>(0).unwrap();
    let cmrep1 = cli.call(NFS_PROG, NFS_VERS, 21, &cm1).await;
    assert_eq!(parse_rpc_accepted(&cmrep1).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_INVAL as u32);

    let mut cm2 = Vec::new();
    push_opaque(&mut cm2, &root_fh);
    cm2.write_u64::<BigEndian>(0).unwrap();
    cm2.write_u32::<BigEndian>(0).unwrap();
    let cmrep2 = cli.call(NFS_PROG, NFS_VERS, 21, &cm2).await;
    assert_eq!(parse_rpc_accepted(&cmrep2).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_ISDIR as u32);

    let _ = std::fs::remove_file(&secret);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r4_write_and_setattr_refresh_parent_readdirplus_cache() {
    let root = make_temp_dir("stale_dir_attr");
    std::fs::write(root.join("f.txt"), b"abc").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_secs(60)).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // Prime wire_dir cache via READDIRPLUS
    let mut rdp = Vec::new();
    push_opaque(&mut rdp, &root_fh);
    rdp.write_u64::<BigEndian>(0).unwrap();
    rdp.extend_from_slice(&[0u8; 8]);
    rdp.write_u32::<BigEndian>(8192).unwrap();
    rdp.write_u32::<BigEndian>(32768).unwrap();
    let rep0 = cli.call(NFS_PROG, NFS_VERS, 17, &rdp).await;
    assert_eq!(find_readdirplus_entry_attr(&rep0, "f.txt").unwrap().1, 3);

    // Extend file to 20 bytes via WRITE(FILE_SYNC) -> parent READDIRPLUS must immediately see size=20!
    let (_, f_fh) = lookup_fh(&mut cli, &root_fh, "f.txt").await;
    let mut warg = Vec::new();
    push_opaque(&mut warg, &f_fh);
    warg.write_u64::<BigEndian>(0).unwrap();
    warg.write_u32::<BigEndian>(20).unwrap();
    warg.write_u32::<BigEndian>(2).unwrap();
    push_opaque(&mut warg, b"01234567890123456789");
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 7, &warg).await).1.read_u32::<BigEndian>().unwrap(), 0);
    let rep1 = cli.call(NFS_PROG, NFS_VERS, 17, &rdp).await;
    assert_eq!(find_readdirplus_entry_attr(&rep1, "f.txt").unwrap().1, 20, "READDIRPLUS returned stale file size after WRITE!");

    // Change mode via SETATTR -> parent READDIRPLUS must immediately see mode 0o600!
    let mut sarg = Vec::new();
    push_opaque(&mut sarg, &f_fh);
    push_sattr_size(&mut sarg, None, Some(0o600), None);
    sarg.write_u32::<BigEndian>(0).unwrap(); // guard Void
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 2, &sarg).await).1.read_u32::<BigEndian>().unwrap(), 0);
    let rep2 = cli.call(NFS_PROG, NFS_VERS, 17, &rdp).await;
    assert_eq!(find_readdirplus_entry_attr(&rep2, "f.txt").unwrap().0 & 0o777, 0o600, "READDIRPLUS returned stale mode after SETATTR!");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r4_access_bits_mount_notdir_and_mount_dump() {
    let root = make_temp_dir("access_mount");
    std::fs::write(root.join("reg.txt"), b"hi").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_secs(60)).await;
    let mut cli = SimpleClient::connect(&addr).await;
    let (_, reg_fh) = lookup_fh(&mut cli, &root_fh, "reg.txt").await;

    // 1. ACCESS with 0xFFFF_FFFF on regular file: only defined bits <= 0x3F, no LOOKUP(0x02) or DELETE(0x10)
    let mut a1 = Vec::new();
    push_opaque(&mut a1, &reg_fh);
    a1.write_u32::<BigEndian>(0xFFFF_FFFF).unwrap();
    let r1 = cli.call(NFS_PROG, NFS_VERS, 4, &a1).await;
    let (_, mut c1) = parse_rpc_accepted(&r1);
    assert_eq!(c1.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut c1);
    let bits_file = c1.read_u32::<BigEndian>().unwrap();
    assert_eq!(bits_file & !0x3F, 0, "ACCESS echoed undefined high bits: {bits_file:#x}");
    assert_eq!(bits_file & (0x02 | 0x10), 0, "ACCESS granted LOOKUP/DELETE on regular file: {bits_file:#x}");

    // 2. ACCESS with 0xFFFF_FFFF on directory: no EXECUTE(0x20)
    let mut a2 = Vec::new();
    push_opaque(&mut a2, &root_fh);
    a2.write_u32::<BigEndian>(0xFFFF_FFFF).unwrap();
    let r2 = cli.call(NFS_PROG, NFS_VERS, 4, &a2).await;
    let (_, mut c2) = parse_rpc_accepted(&r2);
    assert_eq!(c2.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut c2);
    let bits_dir = c2.read_u32::<BigEndian>().unwrap();
    assert_eq!(bits_dir & !0x3F, 0);
    assert_ne!(bits_dir & 0x02, 0, "ACCESS must grant LOOKUP on directory: {bits_dir:#x}");

    // 3. MOUNTPROC3_MNT on regular file -> MNT3ERR_NOTDIR (20)
    let mut marg = Vec::new();
    push_opaque(&mut marg, b"/reg.txt");
    let mrep = cli.call(MNT_PROG, MNT_VERS, 1, &marg).await;
    assert_eq!(parse_rpc_accepted(&mrep).1.read_u32::<BigEndian>().unwrap(), 20, "MOUNT on regular file must return MNT3ERR_NOTDIR");

    // 4. MOUNTPROC3_DUMP (proc 2) -> accept_stat 0 (SUCCESS)
    let drep = cli.call(MNT_PROG, MNT_VERS, 2, &[]).await;
    let (acc, mut dcur) = parse_rpc_accepted(&drep);
    assert_eq!(acc, 0, "MOUNTPROC3_DUMP must be implemented");
    let _first = dcur.read_u32::<BigEndian>().unwrap();

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r4_fifo_ftype_setattr_size_errors_and_empty_symlink() {
    let root = make_temp_dir("fifo_setattr");
    let fifo_path = root.join("pipe0");
    assert!(Command::new("mkfifo").arg(&fifo_path).status().unwrap().success());
    std::fs::write(root.join("target.txt"), b"hello").unwrap();
    symlink(root.join("target.txt"), root.join("link0")).unwrap();

    let (addr, root_fh) = start_mirror(root.clone(), Duration::ZERO).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. FIFO ftype MUST be NF3FIFO (7), NOT NF3DIR (2)
    let (st, pipe_fh) = lookup_fh(&mut cli, &root_fh, "pipe0").await;
    assert_eq!(st, 0);
    let mut garg = Vec::new();
    push_opaque(&mut garg, &pipe_fh);
    let grep = cli.call(NFS_PROG, NFS_VERS, 1, &garg).await;
    let (_, mut gcur) = parse_rpc_accepted(&grep);
    assert_eq!(gcur.read_u32::<BigEndian>().unwrap(), 0);
    assert_eq!(gcur.read_u32::<BigEndian>().unwrap(), ftype3::NF3FIFO as u32, "FIFO misclassified!");

    // 2. SETATTR(size=0) on directory -> NFS3ERR_ISDIR (21)
    let mut sd = Vec::new();
    push_opaque(&mut sd, &root_fh);
    push_sattr_size(&mut sd, Some(0), None, None);
    sd.write_u32::<BigEndian>(0).unwrap();
    let sdrep = cli.call(NFS_PROG, NFS_VERS, 2, &sd).await;
    assert_eq!(parse_rpc_accepted(&sdrep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_ISDIR as u32);

    // 3. SETATTR(size=0) on symlink -> NFS3ERR_INVAL (22)
    let (_, link_fh) = lookup_fh(&mut cli, &root_fh, "link0").await;
    let mut sl = Vec::new();
    push_opaque(&mut sl, &link_fh);
    push_sattr_size(&mut sl, Some(0), None, None);
    sl.write_u32::<BigEndian>(0).unwrap();
    let slrep = cli.call(NFS_PROG, NFS_VERS, 2, &sl).await;
    assert_eq!(parse_rpc_accepted(&slrep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_INVAL as u32);

    // 4. SYMLINK with empty target "" -> NFS3ERR_INVAL (22)
    let mut sym = Vec::new();
    push_opaque(&mut sym, &root_fh);
    push_opaque(&mut sym, b"bad_empty_sym");
    push_sattr_size(&mut sym, None, None, None);
    push_opaque(&mut sym, b"");
    let symrep = cli.call(NFS_PROG, NFS_VERS, 10, &sym).await;
    assert_eq!(parse_rpc_accepted(&symrep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_INVAL as u32);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_r4_sattr_invalid_nsec_and_readdir_bad_cookieverf() {
    let root = make_temp_dir("nsec_cookie");
    std::fs::write(root.join("a.txt"), b"a").unwrap();
    let (addr, root_fh) = start_mirror(root.clone(), Duration::from_secs(60)).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. CREATE / MKDIR / SYMLINK with mtime.nseconds = 1_500_000_000 -> NFS3ERR_INVAL (22)
    let mut c = Vec::new();
    push_opaque(&mut c, &root_fh);
    push_opaque(&mut c, b"bad_c");
    c.write_u32::<BigEndian>(0).unwrap();
    push_sattr_size(&mut c, None, None, Some(1_500_000_000));
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 8, &c).await).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_INVAL as u32);

    let mut m = Vec::new();
    push_opaque(&mut m, &root_fh);
    push_opaque(&mut m, b"bad_m");
    push_sattr_size(&mut m, None, None, Some(1_500_000_000));
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 9, &m).await).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_INVAL as u32);

    let mut s = Vec::new();
    push_opaque(&mut s, &root_fh);
    push_opaque(&mut s, b"bad_s");
    push_sattr_size(&mut s, None, None, Some(1_500_000_000));
    push_opaque(&mut s, b"a.txt");
    assert_eq!(parse_rpc_accepted(&cli.call(NFS_PROG, NFS_VERS, 10, &s).await).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_INVAL as u32);

    // 2. READDIR(16) with cookie != 0 and mismatched non-zero cookieverf -> NFS3ERR_BAD_COOKIE (10003)
    let mut rd = Vec::new();
    push_opaque(&mut rd, &root_fh);
    rd.write_u64::<BigEndian>(2).unwrap();
    rd.extend_from_slice(&[0xDEu8; 8]);
    rd.write_u32::<BigEndian>(4096).unwrap();
    let rdrep = cli.call(NFS_PROG, NFS_VERS, 16, &rd).await;
    assert_eq!(parse_rpc_accepted(&rdrep).1.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_BAD_COOKIE as u32);

    let _ = std::fs::remove_dir_all(&root);
}
