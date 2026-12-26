use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::fs::Metadata;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::fs_util::{fattr3_differ, metadata_to_fattr3};
use crate::nfs::{createverf3, fattr3, fileid3, ftype3, nfsstat3};
use super::wire_cache::CachedWireDir;
use crate::vfs::DirEntry;

/// Reserved non-zero root fileid (0 is reserved by NFSv3 / `vfs.rs`).
pub const ROOT_FILEID: fileid3 = 1;
/// Hard ceiling on tracked `FSMap` entries to prevent unbounded memory OOM on massive directory walks.
const MAX_FSMAP_ENTRIES: usize = 65_536;

/// Validates a single directory entry filename (`<= 255` bytes, no `..`, `.`, `/`, `\0`).
#[inline]
pub fn validate_filename(name: &[u8]) -> Result<&OsStr, nfsstat3> {
    if name.len() > 255 {
        return Err(nfsstat3::NFS3ERR_NAMETOOLONG);
    }
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') || name.contains(&0) {
        return Err(nfsstat3::NFS3ERR_INVAL);
    }
    Ok(OsStr::from_bytes(name))
}

#[derive(Debug, Clone)]
pub struct FSEntry {
    pub rel_path: PathBuf,
    pub fsmeta: fattr3,
    pub last_stat: Instant,
    pub children_meta: fattr3,
    pub children: Option<BTreeSet<fileid3>>,
    pub dir_snapshot: Option<Arc<Vec<DirEntry>>>,
    pub wire_dir: Option<Arc<CachedWireDir>>,
    pub exclusive_verf: Option<createverf3>,
}

pub struct FSMap {
    pub root: PathBuf,
    pub canonical_root: PathBuf,
    next_fileid: AtomicU64,
    pub id_to_entry: HashMap<fileid3, FSEntry>,
    pub path_to_id: HashMap<PathBuf, fileid3>,
}

impl FSMap {
    pub fn try_new(root: PathBuf) -> std::io::Result<Self> {
        let meta = root.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "MirrorFS root must be a real directory",
            ));
        }
        let canonical_root = std::fs::canonicalize(&root)?;
        let root_fattr = metadata_to_fattr3(ROOT_FILEID, &meta);
        let now = Instant::now();
        let root_entry = FSEntry {
            rel_path: PathBuf::new(), fsmeta: root_fattr, last_stat: now,
            children_meta: root_fattr, children: None, dir_snapshot: None,
            wire_dir: None, exclusive_verf: None,
        };
        let mut id_to_entry = HashMap::with_capacity(256);
        let mut path_to_id = HashMap::with_capacity(256);
        id_to_entry.insert(ROOT_FILEID, root_entry);
        path_to_id.insert(PathBuf::new(), ROOT_FILEID);
        Ok(Self {
            root, canonical_root,
            next_fileid: AtomicU64::new(ROOT_FILEID + 1),
            id_to_entry, path_to_id,
        })
    }

    pub fn ensure_confined_dir(&self, dir_path: &Path) -> Result<(), nfsstat3> {
        if dir_path == self.root { return Ok(()); }
        let meta = std::fs::symlink_metadata(dir_path).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        if meta.file_type().is_symlink() || !meta.is_dir() { return Err(nfsstat3::NFS3ERR_ACCES); }
        let canon = std::fs::canonicalize(dir_path).map_err(|_| nfsstat3::NFS3ERR_NOENT)?;
        if !canon.starts_with(&self.canonical_root) { return Err(nfsstat3::NFS3ERR_ACCES); }
        Ok(())
    }

    pub fn ensure_confined_parent(&self, full_path: &Path) -> Result<(), nfsstat3> {
        match full_path.parent() { Some(p) if p != self.root => self.ensure_confined_dir(p), _ => Ok(()) }
    }

    #[inline]
    pub fn full_path(&self, rel: &Path) -> PathBuf {
        if rel.as_os_str().is_empty() { self.root.clone() } else { self.root.join(rel) }
    }

    pub fn get_path_and_attr(&self, id: fileid3, ttl: Duration) -> Result<(PathBuf, fattr3, bool), nfsstat3> {
        let entry = self.id_to_entry.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let full = self.full_path(&entry.rel_path);
        if id != ROOT_FILEID { self.ensure_confined_parent(&full)?; }
        let fresh = !ttl.is_zero() && entry.last_stat.elapsed() < ttl;
        Ok((full, entry.fsmeta, fresh))
    }

    pub fn get_rel_path(&self, id: fileid3) -> Result<PathBuf, nfsstat3> {
        Ok(self.id_to_entry.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?.rel_path.clone())
    }

    pub fn get_full_path(&self, id: fileid3) -> Result<PathBuf, nfsstat3> {
        let entry = self.id_to_entry.get(&id).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        let full = self.full_path(&entry.rel_path);
        if id != ROOT_FILEID {
            if matches!(entry.fsmeta.ftype, ftype3::NF3DIR) { self.ensure_confined_dir(&full)?; }
            else { self.ensure_confined_parent(&full)?; }
        }
        Ok(full)
    }

    pub fn child_rel_path(&self, dirid: fileid3, name: &OsStr) -> Result<(PathBuf, PathBuf), nfsstat3> {
        let dir = self.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if !matches!(dir.fsmeta.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_NOTDIR); }
        let child_rel = if dir.rel_path.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            self.ensure_confined_dir(&self.root.join(&dir.rel_path))?;
            dir.rel_path.join(name)
        };
        let child_full = self.root.join(&child_rel);
        Ok((child_rel, child_full))
    }

    pub fn lookup_cached(&self, dirid: fileid3, name: &OsStr, ttl: Duration) -> Option<(fileid3, fattr3, fattr3)> {
        let dir = self.id_to_entry.get(&dirid)?;
        let child_rel = if dir.rel_path.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            dir.rel_path.join(name)
        };
        let child_id = *self.path_to_id.get(&child_rel)?;
        let child = self.id_to_entry.get(&child_id)?;
        if !ttl.is_zero() && child.last_stat.elapsed() < ttl {
            return Some((child_id, child.fsmeta, dir.fsmeta));
        }
        None
    }

    /// Removes `id` and ALL tracked descendants matching its `rel_path` prefix (even if `children == None`).
    pub fn delete_entry(&mut self, id: fileid3) -> Vec<fileid3> {
        let Some(rel) = self.id_to_entry.get(&id).map(|e| e.rel_path.clone()) else { return Vec::new(); };
        let ids: Vec<fileid3> = if rel.as_os_str().is_empty() { vec![id] } else {
            self.id_to_entry.iter()
                .filter(|(&cid, e)| cid == id || e.rel_path == rel || e.rel_path.starts_with(&rel))
                .map(|(&cid, _)| cid).collect()
        };
        for &cid in &ids {
            if let Some(ent) = self.id_to_entry.remove(&cid) { self.path_to_id.remove(&ent.rel_path); }
        }
        ids
    }

    /// Applies fresh metadata from disk for `id`, returning `(Result<fattr3>, removed_subtree_ids)`.
    pub fn apply_stat(&mut self, id: fileid3, meta: Option<&Metadata>, now: Instant) -> (Result<fattr3, nfsstat3>, Vec<fileid3>) {
        let Some(meta) = meta else {
            return (Err(nfsstat3::NFS3ERR_NOENT), self.delete_entry(id));
        };
        let new_fattr = metadata_to_fattr3(id, meta);
        let Some(entry) = self.id_to_entry.get_mut(&id) else {
            return (Err(nfsstat3::NFS3ERR_NOENT), Vec::new());
        };
        if entry.fsmeta.ftype as u32 != new_fattr.ftype as u32 {
            return (Err(nfsstat3::NFS3ERR_NOENT), self.delete_entry(id));
        }
        entry.fsmeta = new_fattr;
        entry.last_stat = now;
        (Ok(new_fattr), Vec::new())
    }

    fn evict_excess_leaves(&mut self) {
        if self.id_to_entry.len() < MAX_FSMAP_ENTRIES { return; }
        let victims: Vec<fileid3> = self.id_to_entry.iter()
            .filter(|(&cid, e)| cid != ROOT_FILEID && e.children.is_none() && !matches!(e.fsmeta.ftype, ftype3::NF3DIR))
            .take(1024).map(|(&cid, _)| cid).collect();
        for cid in victims {
            if let Some(ent) = self.id_to_entry.remove(&cid) { self.path_to_id.remove(&ent.rel_path); }
        }
    }

    pub fn upsert_entry(&mut self, rel_path: PathBuf, meta: &Metadata, now: Instant) -> (fileid3, fattr3) {
        if let Some(&existing_id) = self.path_to_id.get(&rel_path) {
            let new_fattr = metadata_to_fattr3(existing_id, meta);
            if let Some(ent) = self.id_to_entry.get_mut(&existing_id) {
                if ent.fsmeta.ftype as u32 == new_fattr.ftype as u32 {
                    ent.fsmeta = new_fattr;
                    ent.last_stat = now;
                    return (existing_id, new_fattr);
                }
            }
            self.delete_entry(existing_id);
        }
        self.evict_excess_leaves();
        let id = self.next_fileid.fetch_add(1, Ordering::Relaxed);
        let fattr = metadata_to_fattr3(id, meta);
        let entry = FSEntry {
            rel_path: rel_path.clone(), fsmeta: fattr, last_stat: now, children_meta: fattr,
            children: None, dir_snapshot: None, wire_dir: None, exclusive_verf: None,
        };
        self.id_to_entry.insert(id, entry);
        self.path_to_id.insert(rel_path, id);
        (id, fattr)
    }

    pub fn apply_dir_listing(
        &mut self,
        dirid: fileid3,
        dir_meta: &Metadata,
        disk_entries: Vec<(OsString, Metadata)>,
        now: Instant,
        serverid: [u8; 8],
    ) -> Result<Vec<fileid3>, nfsstat3> {
        let dir_rel = self.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?.rel_path.clone();
        let dir_fattr = metadata_to_fattr3(dirid, dir_meta);
        let mut new_children = BTreeSet::new();
        for (fname, meta) in disk_entries {
            let child_rel = if dir_rel.as_os_str().is_empty() {
                PathBuf::from(&fname)
            } else {
                dir_rel.join(&fname)
            };
            let (cid, _) = self.upsert_entry(child_rel, &meta, now);
            new_children.insert(cid);
        }

        let mut removed_ids = Vec::new();
        if let Some(old_children) = self
            .id_to_entry
            .get(&dirid)
            .and_then(|e| e.children.clone())
        {
            for old_id in old_children {
                if !new_children.contains(&old_id) {
                    removed_ids.extend(self.delete_entry(old_id));
                }
            }
        }

        let mut snap = Vec::with_capacity(new_children.len());
        for &fid in &new_children {
            if let Some(ce) = self.id_to_entry.get(&fid) {
                if let Some(fname) = ce.rel_path.file_name() {
                    snap.push(DirEntry { fileid: fid, name: fname.as_bytes().into(), attr: ce.fsmeta });
                }
            }
        }
        if let Some(dir_ent) = self.id_to_entry.get_mut(&dirid) {
            dir_ent.fsmeta = dir_fattr;
            dir_ent.last_stat = now;
            // CRITICAL FIX: sync children_meta so subsequent readdir hits cache!
            dir_ent.children_meta = dir_fattr;
            dir_ent.children = Some(new_children);
            dir_ent.wire_dir = Some(CachedWireDir::build(&snap, serverid));
            dir_ent.dir_snapshot = Some(Arc::new(snap));
        }
        Ok(removed_ids)
    }

    /// Updates cached metadata for a single file after write/setattr/commit
    /// and invalidates its parent directory's cached `READDIRPLUS` wire page.
    pub fn update_file_meta(&mut self, id: fileid3, meta: &Metadata, now: Instant) -> fattr3 {
        let fattr = metadata_to_fattr3(id, meta);
        let parent_rel = if let Some(ent) = self.id_to_entry.get_mut(&id) {
            ent.fsmeta = fattr;
            ent.last_stat = now;
            ent.exclusive_verf = None; // RFC 1813 §3.3.8: clear EXCLUSIVE verifier on SETATTR/WRITE
            ent.rel_path.parent().map(|p| p.to_path_buf())
        } else {
            None
        };
        if let Some(prel) = parent_rel {
            let pid = if prel.as_os_str().is_empty() {
                ROOT_FILEID
            } else {
                self.path_to_id.get(&prel).copied().unwrap_or(ROOT_FILEID)
            };
            if let Some(p_ent) = self.id_to_entry.get_mut(&pid) {
                p_ent.dir_snapshot = None;
                p_ent.wire_dir = None;
            }
        }
        fattr
    }

    pub fn dir_children_fresh(&self, dirid: fileid3, ttl: Duration) -> Result<bool, nfsstat3> {
        let entry = self.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if !matches!(entry.fsmeta.ftype, ftype3::NF3DIR) {
            return Err(nfsstat3::NFS3ERR_NOTDIR);
        }
        let fresh = entry.children.is_some()
            && entry.wire_dir.is_some()
            && !fattr3_differ(&entry.children_meta, &entry.fsmeta)
            && !ttl.is_zero()
            && entry.last_stat.elapsed() < ttl;
        Ok(fresh)
    }

    /// Updates `FSMap` after an OS `rename(from_path, to_path)` succeeds, including
    /// cleaning up overwritten targets and recursively rewriting descendant paths for directories!
    pub fn apply_rename(
        &mut self,
        from_dirid: fileid3,
        from_rel: &Path,
        to_dirid: fileid3,
        to_rel: &Path,
    ) -> Vec<fileid3> {
        let mut invalidated = Vec::new();
        if from_rel == to_rel {
            return invalidated;
        }
        // 1. Clean up overwritten destination entry if tracked
        if let Some(&overwritten_id) = self.path_to_id.get(to_rel) {
            let deleted = self.delete_entry(overwritten_id);
            invalidated.extend(deleted);
            if let Some(to_dir) = self.id_to_entry.get_mut(&to_dirid) {
                if let Some(ref mut ch) = to_dir.children {
                    ch.remove(&overwritten_id);
                }
            }
        }
        // 2. Move source entry + update ALL tracked descendants by path prefix (even if children == None)
        if let Some(&src_id) = self.path_to_id.get(from_rel) {
            let subtree: Vec<fileid3> = self
                .id_to_entry
                .iter()
                .filter(|(_, e)| e.rel_path == from_rel || e.rel_path.starts_with(from_rel))
                .map(|(&cid, _)| cid)
                .collect();
            for cid in subtree {
                if let Some(ent) = self.id_to_entry.get_mut(&cid) {
                    let old_path = ent.rel_path.clone();
                    let new_path = if old_path == from_rel {
                        to_rel.to_path_buf()
                    } else if let Ok(suffix) = old_path.strip_prefix(from_rel) {
                        to_rel.join(suffix)
                    } else {
                        continue;
                    };
                    self.path_to_id.remove(&old_path);
                    ent.rel_path = new_path.clone();
                    self.path_to_id.insert(new_path, cid);
                    invalidated.push(cid);
                }
            }
            if from_dirid != to_dirid {
                if let Some(from_dir) = self.id_to_entry.get_mut(&from_dirid) {
                    if let Some(ref mut ch) = from_dir.children {
                        ch.remove(&src_id);
                    }
                }
                if let Some(to_dir) = self.id_to_entry.get_mut(&to_dirid) {
                    if let Some(ref mut ch) = to_dir.children {
                        ch.insert(src_id);
                    }
                }
            }
        }
        for did in [from_dirid, to_dirid] {
            if let Some(d) = self.id_to_entry.get_mut(&did) { d.dir_snapshot = None; d.wire_dir = None; }
        }
        invalidated
    }

    /// Returns `(parent_id, parent_attr, dir_attr)` for `LOOKUP("..")`, strictly clamped at `ROOT_FILEID`.
    pub fn parent_of(&self, dirid: fileid3) -> Result<(fileid3, fattr3, fattr3), nfsstat3> {
        let dir = self.id_to_entry.get(&dirid).ok_or(nfsstat3::NFS3ERR_NOENT)?;
        if !matches!(dir.fsmeta.ftype, ftype3::NF3DIR) { return Err(nfsstat3::NFS3ERR_NOTDIR); }
        let parent_id = match dir.rel_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => self.path_to_id.get(p).copied().unwrap_or(ROOT_FILEID),
            _ => ROOT_FILEID,
        };
        let parent_attr = self.id_to_entry.get(&parent_id).map(|e| e.fsmeta).unwrap_or(dir.fsmeta);
        Ok((parent_id, parent_attr, dir.fsmeta))
    }

    /// Refreshes a parent directory entry metadata after mutation so `wcc_data.after` stays accurate.
    pub fn refresh_dir_meta(&mut self, dirid: fileid3, meta: &Metadata, now: Instant) {
        let df = metadata_to_fattr3(dirid, meta);
        if let Some(dir_ent) = self.id_to_entry.get_mut(&dirid) {
            dir_ent.fsmeta = df;
            dir_ent.last_stat = now;
            dir_ent.dir_snapshot = None;
            dir_ent.wire_dir = None;
            if dir_ent.children.is_some() {
                dir_ent.children_meta = df;
            }
        }
    }
}
