mod common;

use std::collections::HashSet;
use std::io::Cursor;

use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use common::*;
use nfsserve::nfs::nfsstat3;
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;

async fn start_mock(num_files: usize, readonly: bool, export_name: Option<&str>) -> (String, std::sync::Arc<std::sync::Mutex<TestState>>, Vec<u8>) {
    let (fs, state) = MockFS::new(num_files, readonly);
    let root_fh = fs.id_to_fh(1).data;
    let mut listener = NFSTcpListener::bind("127.0.0.1:0", fs).await.unwrap();
    if let Some(name) = export_name {
        listener.with_export_name(name);
    }
    let addr = format!("127.0.0.1:{}", listener.get_listen_port());
    tokio::spawn(async move {
        let _ = listener.handle_forever().await;
    });
    (addr, state, root_fh)
}

#[tokio::test]
async fn test_setattr_guard_mismatch_no_double_reply_or_mutation() {
    let (addr, state, root_fh) = start_mock(2, false, None).await;
    let mut cli = SimpleClient::connect(&addr).await;
    // Lookup item_000.txt -> id 10
    let mut larg = Vec::new();
    push_opaque(&mut larg, &root_fh);
    push_opaque(&mut larg, b"item_000.txt");
    let lrep = cli.call(NFS_PROG, NFS_VERS, 3, &larg).await;
    let (acc, mut cur) = parse_rpc_accepted(&lrep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    let fh_len = cur.read_u32::<BigEndian>().unwrap() as usize;
    let file_fh = lrep[cur.position() as usize..cur.position() as usize + fh_len].to_vec();

    // SETATTR with size=0 and mismatching ctime guard (999, 0) != (1000, 50)
    let mut sarg = Vec::new();
    push_opaque(&mut sarg, &file_fh);
    sarg.write_u32::<BigEndian>(0).unwrap(); // mode Void
    sarg.write_u32::<BigEndian>(0).unwrap(); // uid Void
    sarg.write_u32::<BigEndian>(0).unwrap(); // gid Void
    sarg.write_u32::<BigEndian>(1).unwrap(); // size Some
    sarg.write_u64::<BigEndian>(0).unwrap();
    sarg.write_u32::<BigEndian>(0).unwrap(); // atime DONT_CHANGE
    sarg.write_u32::<BigEndian>(0).unwrap(); // mtime DONT_CHANGE
    sarg.write_u32::<BigEndian>(1).unwrap(); // guard TRUE
    sarg.write_u32::<BigEndian>(999).unwrap();
    sarg.write_u32::<BigEndian>(0).unwrap();

    let rep = cli.call(NFS_PROG, NFS_VERS, 2, &sarg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_NOT_SYNC as u32);
    skip_wcc_data(&mut cur);
    assert_eq!(cur.position() as usize, rep.len(), "trailing bytes from double reply!");
    assert_eq!(state.lock().unwrap().setattr_calls, 0, "setattr mutated file despite guard mismatch!");
}

#[tokio::test]
async fn test_setattr_and_readlink_and_fsinfo_error_wire_format() {
    let (addr, state, root_fh) = start_mock(1, false, None).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. SETATTR with bad handle must return wcc_data
    let mut sarg = Vec::new();
    push_opaque(&mut sarg, &[1, 2, 3]);
    for _ in 0..7 {
        sarg.write_u32::<BigEndian>(0).unwrap();
    }
    let rep = cli.call(NFS_PROG, NFS_VERS, 2, &sarg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_BADHANDLE as u32);
    skip_wcc_data(&mut cur);
    assert_eq!(cur.position() as usize, rep.len());

    // 2. READLINK with bad handle must return post_op_attr
    let mut rarg = Vec::new();
    push_opaque(&mut rarg, &[1, 2, 3]);
    let rep = cli.call(NFS_PROG, NFS_VERS, 5, &rarg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_BADHANDLE as u32);
    skip_post_op_attr(&mut cur);
    assert_eq!(cur.position() as usize, rep.len());

    // 3. FSINFO when VFS returns error must include post_op_attr
    state.lock().unwrap().fail_fsinfo = true;
    let mut farg = Vec::new();
    push_opaque(&mut farg, &root_fh);
    let rep = cli.call(NFS_PROG, NFS_VERS, 19, &farg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_IO as u32);
    skip_post_op_attr(&mut cur);
    assert_eq!(cur.position() as usize, rep.len());
}

#[tokio::test]
async fn test_rename_errors_include_two_wcc_data() {
    let (addr_ro, _, root_fh_ro) = start_mock(1, true, None).await;
    let mut cli_ro = SimpleClient::connect(&addr_ro).await;
    let mut arg = Vec::new();
    push_opaque(&mut arg, &root_fh_ro);
    push_opaque(&mut arg, b"a");
    push_opaque(&mut arg, &root_fh_ro);
    push_opaque(&mut arg, b"b");
    let rep = cli_ro.call(NFS_PROG, NFS_VERS, 14, &arg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_ROFS as u32);
    skip_wcc_data(&mut cur);
    skip_wcc_data(&mut cur);
    assert_eq!(cur.position() as usize, rep.len());

    let (addr_rw, _, _) = start_mock(1, false, None).await;
    let mut cli_rw = SimpleClient::connect(&addr_rw).await;
    let mut bad = Vec::new();
    push_opaque(&mut bad, &[9, 9]);
    push_opaque(&mut bad, b"a");
    push_opaque(&mut bad, &[9, 9]);
    push_opaque(&mut bad, b"b");
    let rep = cli_rw.call(NFS_PROG, NFS_VERS, 14, &bad).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_BADHANDLE as u32);
    skip_wcc_data(&mut cur);
    skip_wcc_data(&mut cur);
    assert_eq!(cur.position() as usize, rep.len());
}

#[tokio::test]
async fn test_readdir_pagination_and_toosmall_no_underflow() {
    let (addr, _, root_fh) = start_mock(40, false, None).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. Small dircount (< 128) must NOT panic; must return NFS3ERR_TOOSMALL
    let mut small_arg = Vec::new();
    push_opaque(&mut small_arg, &root_fh);
    small_arg.write_u64::<BigEndian>(0).unwrap();
    small_arg.extend_from_slice(&[0u8; 8]);
    small_arg.write_u32::<BigEndian>(16).unwrap();
    let rep = cli.call(NFS_PROG, NFS_VERS, 16, &small_arg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_TOOSMALL as u32);

    // 2. Small READDIRPLUS maxcount (< 128) must return NFS3ERR_TOOSMALL
    let mut small_plus = Vec::new();
    push_opaque(&mut small_plus, &root_fh);
    small_plus.write_u64::<BigEndian>(0).unwrap();
    small_plus.extend_from_slice(&[0u8; 8]);
    small_plus.write_u32::<BigEndian>(64).unwrap();
    small_plus.write_u32::<BigEndian>(64).unwrap();
    let rep = cli.call(NFS_PROG, NFS_VERS, 17, &small_plus).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), nfsstat3::NFS3ERR_TOOSMALL as u32);

    // 3. Paginated READDIR across multiple pages must advance cookie & return all 40 unique files
    let mut seen = HashSet::new();
    let mut cookie = 0u64;
    let mut pages = 0;
    loop {
        pages += 1;
        assert!(pages <= 20, "READDIR pagination looped infinitely!");
        let mut arg = Vec::new();
        push_opaque(&mut arg, &root_fh);
        arg.write_u64::<BigEndian>(cookie).unwrap();
        arg.extend_from_slice(&[0u8; 8]);
        arg.write_u32::<BigEndian>(320).unwrap();
        let rep = cli.call(NFS_PROG, NFS_VERS, 16, &arg).await;
        let (acc, mut cur) = parse_rpc_accepted(&rep);
        assert_eq!(acc, 0);
        assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
        skip_post_op_attr(&mut cur);
        cur.set_position(cur.position() + 8); // cookieverf
        while cur.read_u32::<BigEndian>().unwrap() != 0 {
            let fid = cur.read_u64::<BigEndian>().unwrap();
            let nlen = cur.read_u32::<BigEndian>().unwrap() as usize;
            let pad = (4 - (nlen % 4)) % 4;
            let pos = cur.position() as usize;
            let name = rep[pos..pos + nlen].to_vec();
            cur.set_position((pos + nlen + pad) as u64);
            cookie = cur.read_u64::<BigEndian>().unwrap();
            assert!(seen.insert((fid, name)), "duplicate entry across pages!");
        }
        let eof = cur.read_u32::<BigEndian>().unwrap() != 0;
        if eof {
            break;
        }
    }
    assert_eq!(seen.len(), 40);
    assert!(pages >= 2, "expected multiple pages");
}

#[tokio::test]
async fn test_create_exclusive_commit_and_access_ro() {
    let (addr, _, root_fh) = start_mock(1, false, None).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // CREATE EXCLUSIVE with 8-byte createverf3
    let mut carg = Vec::new();
    push_opaque(&mut carg, &root_fh);
    push_opaque(&mut carg, b"excl.bin");
    carg.write_u32::<BigEndian>(2).unwrap(); // EXCLUSIVE
    carg.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let rep = cli.call(NFS_PROG, NFS_VERS, 8, &carg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);

    // COMMIT (proc 21)
    let mut cmarg = Vec::new();
    push_opaque(&mut cmarg, &root_fh);
    cmarg.write_u64::<BigEndian>(0).unwrap();
    cmarg.write_u32::<BigEndian>(0).unwrap();
    let rep = cli.call(NFS_PROG, NFS_VERS, 21, &cmarg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0, "COMMIT must be supported (not PROC_UNAVAIL)");
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    skip_wcc_data(&mut cur);
    assert_eq!(rep.len() - cur.position() as usize, 8, "COMMIT must return 8-byte writeverf3");

    // Read-only ACCESS must preserve ACCESS3_EXECUTE (0x20) and propagate NOENT
    let (addr_ro, _, root_fh_ro) = start_mock(1, true, None).await;
    let mut cli_ro = SimpleClient::connect(&addr_ro).await;
    let mut aarg = Vec::new();
    push_opaque(&mut aarg, &root_fh_ro);
    aarg.write_u32::<BigEndian>(0x003f).unwrap();
    let rep = cli_ro.call(NFS_PROG, NFS_VERS, 4, &aarg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0);
    skip_post_op_attr(&mut cur);
    let granted = cur.read_u32::<BigEndian>().unwrap();
    assert_eq!(granted, 0x0023, "RO access should grant READ|LOOKUP|EXECUTE");
}

#[tokio::test]
async fn test_mount_version_umnt_void_and_export_boundary() {
    let (addr, _, _) = start_mock(1, false, Some("foo")).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // Wrong mount version -> PROG_MISMATCH (accept_stat=2, low=3, high=3)
    let rep = cli.call(MNT_PROG, 1, 0, &[]).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 2);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 3);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 3);

    // Export boundary: /foobar must NOT match /foo
    let mut marg = Vec::new();
    push_opaque(&mut marg, b"/foobar");
    let rep = cli.call(MNT_PROG, MNT_VERS, 1, &marg).await;
    let (acc, mut cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 2); // MNT3ERR_NOENT

    // UMNT must return void (0 bytes after accept_stat)
    let mut uarg = Vec::new();
    push_opaque(&mut uarg, b"/foo");
    let rep = cli.call(MNT_PROG, MNT_VERS, 3, &uarg).await;
    let (acc, cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.position() as usize, rep.len(), "UMNT reply must be void!");

    // UMNTALL must return void
    let rep = cli.call(MNT_PROG, MNT_VERS, 4, &[]).await;
    let (acc, cur) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);
    assert_eq!(cur.position() as usize, rep.len(), "UMNTALL reply must be void!");
}

#[tokio::test]
async fn test_rpc_mismatch_oom_guard_ipv6_and_retransmission() {
    let (addr, state, root_fh) = start_mock(1, false, None).await;
    let mut cli = SimpleClient::connect(&addr).await;

    // 1. RPC version != 2 -> MSG_DENIED, RPC_MISMATCH (low=2, high=2)
    let rep = cli.call_with_xid(77, 1, NFS_PROG, NFS_VERS, 0, &[]).await;
    let mut cur = Cursor::new(rep.as_slice());
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 77);
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 1); // REPLY
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 1); // MSG_DENIED
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 0); // RPC_MISMATCH
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 2); // low=2
    assert_eq!(cur.read_u32::<BigEndian>().unwrap(), 2); // high=2

    // 2. Retransmission: idempotent GETATTR with same XID must reply both times
    let mut garg = Vec::new();
    push_opaque(&mut garg, &root_fh);
    let r1 = cli.call_with_xid(8888, 2, NFS_PROG, NFS_VERS, 1, &garg).await;
    let r2 = cli.call_with_xid(8888, 2, NFS_PROG, NFS_VERS, 1, &garg).await;
    assert_eq!(r1, r2);

    // 3. Non-idempotent CREATE retransmission with same XID must replay cached reply & NOT double-create!
    let mut carg = Vec::new();
    push_opaque(&mut carg, &root_fh);
    push_opaque(&mut carg, b"once.txt");
    carg.write_u32::<BigEndian>(0).unwrap(); // UNCHECKED
    for _ in 0..6 {
        carg.write_u32::<BigEndian>(0).unwrap();
    }
    let c1 = cli.call_with_xid(9999, 2, NFS_PROG, NFS_VERS, 8, &carg).await;
    let c2 = cli.call_with_xid(9999, 2, NFS_PROG, NFS_VERS, 8, &carg).await;
    assert_eq!(c1, c2);
    assert_eq!(state.lock().unwrap().create_calls, 1, "retransmitted CREATE executed twice!");

    // 4. Oversized fragment header DoS attempt must NOT crash server
    let mut bad_cli = SimpleClient::connect(&addr).await;
    let mut dos = Vec::new();
    dos.write_u32::<BigEndian>(0xFFFF_FFFF).unwrap(); // 2 GiB fragment!
    bad_cli.send_raw_frame(&dos).await;
    drop(bad_cli);

    // Server must still be alive and responsive
    let mut ok_cli = SimpleClient::connect(&addr).await;
    let rep = ok_cli.call(NFS_PROG, NFS_VERS, 0, &[]).await;
    let (acc, _) = parse_rpc_accepted(&rep);
    assert_eq!(acc, 0);

    // 5. IPv6 address binding format "[::1]:0" must parse without AddrNotAvailable port error
    let (fs6, _) = MockFS::new(1, true);
    if let Err(e) = NFSTcpListener::bind("[::1]:0", fs6).await {
        assert_ne!(e.kind(), std::io::ErrorKind::AddrNotAvailable, "IPv6 split_once bug: {e}");
    }
}
