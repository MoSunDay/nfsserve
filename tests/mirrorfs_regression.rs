use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nfsserve::mirror_fs::MirrorFS;
use nfsserve::nfs::{nfsstat3, sattr3, set_size3, stable_how};
use nfsserve::vfs::NFSFileSystem;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nfsserve_mfs_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn test_mirrorfs_root_id_no_collision_and_path_traversal_blocked() {
    let root = make_temp_dir("root_traversal");
    let fs = MirrorFS::with_meta_ttl(root.clone(), Duration::ZERO);

    assert_eq!(fs.root_dir(), 1);
    let root_attr = fs.getattr(1).await.unwrap();
    assert_eq!(root_attr.fileid, 1);

    let (fid, fattr) = fs.create(1, &b"first.txt".as_slice().into(), sattr3::default()).await.unwrap();
    assert!(fid >= 2, "first child fileid must not collide with root (1), got {fid}");
    assert_eq!(fattr.fileid, fid);

    // RFC 1813: "." and ".." on root clamp safely to root (1), while path escapes are rejected
    assert_eq!(fs.lookup(1, &b".".as_slice().into()).await.unwrap(), 1);
    assert_eq!(fs.lookup(1, &b"..".as_slice().into()).await.unwrap(), 1);
    for bad in [b"a/b".as_slice(), b"../etc/passwd", b"foo\0bar", b""] {
        assert!(
            matches!(fs.lookup(1, &bad.into()).await, Err(nfsstat3::NFS3ERR_INVAL)),
            "expected NFS3ERR_INVAL for {bad:?}"
        );
    }
    for bad in [b"..".as_slice(), b".", b"a/b", b"../etc/passwd", b"foo\0bar", b""] {
        assert!(
            matches!(fs.create(1, &bad.into(), sattr3::default()).await, Err(nfsstat3::NFS3ERR_INVAL)),
            "expected NFS3ERR_INVAL on create for {bad:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_mirrorfs_dir_rename_updates_descendants_and_overwrite() {
    let root = make_temp_dir("dir_rename");
    let fs = MirrorFS::with_meta_ttl(root.clone(), Duration::ZERO);

    let (dir_a, _) = fs.mkdir(1, &b"dirA".as_slice().into()).await.unwrap();
    let (sub, _) = fs.mkdir(dir_a, &b"sub".as_slice().into()).await.unwrap();
    let (file_id, _) = fs.create(sub, &b"hello.txt".as_slice().into(), sattr3::default()).await.unwrap();
    fs.write(file_id, 0, b"original").await.unwrap();

    // Rename dirA -> dirB; existing child fileid MUST continue working!
    fs.rename(1, &b"dirA".as_slice().into(), 1, &b"dirB".as_slice().into()).await.unwrap();
    let (data, eof) = fs.read(file_id, 0, 64).await.unwrap();
    assert_eq!(data, b"original");
    assert!(eof);
    fs.write(file_id, 8, b"_moved").await.unwrap();
    assert_eq!(std::fs::read(root.join("dirB/sub/hello.txt")).unwrap(), b"original_moved");

    // Overwriting rename must clean up old target and invalidate its FD
    let (f1, _) = fs.create(1, &b"src.txt".as_slice().into(), sattr3::default()).await.unwrap();
    let (f2, _) = fs.create(1, &b"dst.txt".as_slice().into(), sattr3::default()).await.unwrap();
    fs.write(f1, 0, b"NEW_DATA").await.unwrap();
    fs.write(f2, 0, b"OLD_DATA").await.unwrap();
    let _ = fs.read(f2, 0, 16).await.unwrap(); // populate FD cache for f2
    fs.rename(1, &b"src.txt".as_slice().into(), 1, &b"dst.txt".as_slice().into()).await.unwrap();
    assert!(fs.getattr(f2).await.is_err(), "overwritten target id must be evicted");
    let (after, _) = fs.read(f1, 0, 16).await.unwrap();
    assert_eq!(after, b"NEW_DATA");

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn test_mirrorfs_remove_rmdir_broken_symlink_and_concurrent_unstable_commit() {
    let root = make_temp_dir("ops_commit");
    // Create a broken symlink to ensure readdir does NOT panic!
    symlink("/nonexistent/dangling/target", root.join("broken_link")).unwrap();
    let fs = Arc::new(MirrorFS::new(root.clone()));

    let listing = fs.readdir(1, 0, 100).await.unwrap();
    assert!(listing.end);
    assert!(listing.entries.iter().any(|e| e.name.as_ref() == b"broken_link"));

    // remove vs rmdir type enforcement
    let (d, _) = fs.mkdir(1, &b"adir".as_slice().into()).await.unwrap();
    let (f, _) = fs.create(d, &b"afile".as_slice().into(), sattr3::default()).await.unwrap();
    assert!(matches!(fs.remove(1, &b"adir".as_slice().into()).await, Err(nfsstat3::NFS3ERR_ISDIR)));
    assert!(matches!(fs.rmdir(d, &b"afile".as_slice().into()).await, Err(nfsstat3::NFS3ERR_NOTDIR)));
    assert!(matches!(fs.rmdir(1, &b"adir".as_slice().into()).await, Err(nfsstat3::NFS3ERR_NOTEMPTY)));
    fs.remove(d, &b"afile".as_slice().into()).await.unwrap();
    assert!(fs.getattr(f).await.is_err());
    fs.rmdir(1, &b"adir".as_slice().into()).await.unwrap();

    // Concurrent UNSTABLE writes + COMMIT + read_with_attr integrity
    let (big_id, _) = fs.create(1, &b"concurrent.bin".as_slice().into(), sattr3::default()).await.unwrap();
    let mut handles = Vec::new();
    for i in 0u64..16 {
        let fs_c = Arc::clone(&fs);
        handles.push(tokio::spawn(async move {
            let chunk = vec![(i as u8).wrapping_add(1); 4096];
            let (_, committed) = fs_c
                .write_with_stable(big_id, i * 4096, &chunk, stable_how::UNSTABLE)
                .await
                .unwrap();
            assert_eq!(committed, stable_how::UNSTABLE);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let committed_attr = fs.commit(big_id, 0, 0).await.unwrap();
    assert_eq!(committed_attr.size, 16 * 4096);
    for i in 0u64..16 {
        let (bytes, _, attr) = fs.read_with_attr(big_id, i * 4096, 4096).await.unwrap();
        assert_eq!(bytes.len(), 4096);
        assert!(bytes.iter().all(|&b| b == (i as u8).wrapping_add(1)));
        assert_eq!(attr.unwrap().size, 16 * 4096);
    }

    // Truncate via setattr invalidates FD and shrinks file
    let trunc_attr = fs
        .setattr(
            big_id,
            sattr3 {
                size: set_size3::size(128),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(trunc_attr.size, 128);

    let _ = std::fs::remove_dir_all(&root);
}
