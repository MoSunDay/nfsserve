use num_traits::cast::FromPrimitive;

use crate::context::RPCContext;
use crate::nfs::{self, fattr3, nfsstat3, post_op_attr, stable_how, wcc_data};
use crate::rpc::write_success_reply_header;
use crate::vfs::VFSCapabilities;
use crate::xdr::{MAX_XDR_OPAQUE_LEN, XDR};

const MAX_NFS_READ_COUNT: u32 = 1024 * 1024;
const MAX_NFS_WRITE_COUNT: u32 = 1024 * 1024;

#[inline]
fn read_be_u32(buf: &[u8], off: &mut usize) -> Option<u32> {
    let b = buf.get(*off..*off + 4)?;
    *off += 4;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_be_u64(buf: &[u8], off: &mut usize) -> Option<u64> {
    let b = buf.get(*off..*off + 8)?;
    *off += 8;
    Some(u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

#[inline]
fn read_opaque<'a>(buf: &'a [u8], off: &mut usize) -> Option<&'a [u8]> {
    let len = read_be_u32(buf, off)? as usize;
    if len > MAX_XDR_OPAQUE_LEN {
        return None;
    }
    let start = *off;
    let pad = (4 - (len & 3)) & 3;
    let end = start.checked_add(len)?.checked_add(pad)?;
    if end > buf.len() {
        return None;
    }
    if pad > 0 && buf[start + len..end].iter().any(|&b| b != 0) {
        return None;
    }
    *off = end;
    Some(&buf[start..start + len])
}

#[inline]
fn encode_fattr3_into(attr: &fattr3, dst: &mut [u8]) {
    dst[0..4].copy_from_slice(&(attr.ftype as u32).to_be_bytes());
    dst[4..8].copy_from_slice(&attr.mode.to_be_bytes());
    dst[8..12].copy_from_slice(&attr.nlink.to_be_bytes());
    dst[12..16].copy_from_slice(&attr.uid.to_be_bytes());
    dst[16..20].copy_from_slice(&attr.gid.to_be_bytes());
    dst[20..28].copy_from_slice(&attr.size.to_be_bytes());
    dst[28..36].copy_from_slice(&attr.used.to_be_bytes());
    dst[36..40].copy_from_slice(&attr.rdev.specdata1.to_be_bytes());
    dst[40..44].copy_from_slice(&attr.rdev.specdata2.to_be_bytes());
    dst[44..52].copy_from_slice(&attr.fsid.to_be_bytes());
    dst[52..60].copy_from_slice(&attr.fileid.to_be_bytes());
    dst[60..64].copy_from_slice(&attr.atime.seconds.to_be_bytes());
    dst[64..68].copy_from_slice(&attr.atime.nseconds.to_be_bytes());
    dst[68..72].copy_from_slice(&attr.mtime.seconds.to_be_bytes());
    dst[72..76].copy_from_slice(&attr.mtime.nseconds.to_be_bytes());
    dst[76..80].copy_from_slice(&attr.ctime.seconds.to_be_bytes());
    dst[80..84].copy_from_slice(&attr.ctime.nseconds.to_be_bytes());
}

/// Pure synchronous straight-line dispatcher for hot NFSv3 procedures.
/// Zero `Box<dyn Future>`, zero `Pin`, zero `Waker`, zero heap allocations.
/// Returns `None` for any ineligible procedure, malformed input, or async-only VFS
/// so the caller seamlessly falls back to `handle_nfs`.
#[inline]
pub fn try_handle_nfs_sync(
    xid: u32,
    proc_id: u32,
    args: &[u8],
    out: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Option<Result<(), anyhow::Error>> {
    match proc_id {
        0 => {
            if !args.is_empty() {
                return None;
            }
            // NFSPROC3_NULL: 24-byte RPC success header
            let mut pkt = [0u8; 24];
            pkt[0..4].copy_from_slice(&xid.to_be_bytes());
            pkt[7] = 1;
            out.extend_from_slice(&pkt);
            Some(Ok(()))
        },
        1 => sync_getattr(xid, args, out, context),
        3 => sync_lookup(xid, args, out, context),
        6 => sync_read(xid, args, out, context),
        7 => sync_write(xid, args, out, context),
        17 => sync_readdirplus(xid, args, out, context),
        _ => None,
    }
}

#[inline]
fn sync_getattr(xid: u32, args: &[u8], out: &mut Vec<u8>, context: &RPCContext<'_>) -> Option<Result<(), anyhow::Error>> {
    let mut off = 0usize;
    let fh = read_opaque(args, &mut off)?;
    if off != args.len() {
        return None;
    }
    let id = match context.vfs.fh_bytes_to_id(fh) {
        Ok(id) => id,
        Err(stat) => {
            let mut pkt = [0u8; 28];
            pkt[0..4].copy_from_slice(&xid.to_be_bytes());
            pkt[7] = 1;
            pkt[24..28].copy_from_slice(&(stat as u32).to_be_bytes());
            out.extend_from_slice(&pkt);
            return Some(Ok(()));
        },
    };
    let res = context.vfs.try_getattr_sync(id)?;
    match res {
        Ok(attr) => {
            // Single 112-byte stack buffer: rpc_ok(24) + NFS3_OK(4) + fattr3(84)
            let mut pkt = [0u8; 112];
            pkt[0..4].copy_from_slice(&xid.to_be_bytes());
            pkt[7] = 1;
            encode_fattr3_into(&attr, &mut pkt[28..112]);
            out.extend_from_slice(&pkt);
        },
        Err(stat) => {
            let mut pkt = [0u8; 28];
            pkt[0..4].copy_from_slice(&xid.to_be_bytes());
            pkt[7] = 1;
            pkt[24..28].copy_from_slice(&(stat as u32).to_be_bytes());
            out.extend_from_slice(&pkt);
        },
    }
    Some(Ok(()))
}

#[inline]
fn sync_lookup(xid: u32, args: &[u8], out: &mut Vec<u8>, context: &RPCContext<'_>) -> Option<Result<(), anyhow::Error>> {
    let mut off = 0usize;
    let dir_fh = read_opaque(args, &mut off)?;
    let name = read_opaque(args, &mut off)?;
    if off != args.len() {
        return None;
    }
    let dirid = match context.vfs.fh_bytes_to_id(dir_fh) {
        Ok(id) => id,
        Err(stat) => {
            let mut pkt = [0u8; 32];
            pkt[0..4].copy_from_slice(&xid.to_be_bytes());
            pkt[7] = 1;
            pkt[24..28].copy_from_slice(&(stat as u32).to_be_bytes());
            out.extend_from_slice(&pkt);
            return Some(Ok(()));
        },
    };
    let res = context.vfs.try_lookup_sync(dirid, name)?;
    match res {
        Ok((fid, Some(obj), Some(dir))) => {
            // Zero-alloc reply: rpc_ok(24) + status(4) + write_xdr_fh(20) + obj_attr(88) + dir_attr(88)
            out.reserve(224);
            let mut hdr = [0u8; 28];
            hdr[0..4].copy_from_slice(&xid.to_be_bytes());
            hdr[7] = 1;
            out.extend_from_slice(&hdr);
            context.vfs.write_xdr_fh(fid, out);
            let mut attrs = [0u8; 176];
            attrs[0..4].copy_from_slice(&1u32.to_be_bytes());
            encode_fattr3_into(&obj, &mut attrs[4..88]);
            attrs[88..92].copy_from_slice(&1u32.to_be_bytes());
            encode_fattr3_into(&dir, &mut attrs[92..176]);
            out.extend_from_slice(&attrs);
        },
        Ok((fid, obj_opt, dir_opt)) => {
            out.reserve(256);
            let _ = write_success_reply_header(xid, out);
            let _ = nfsstat3::NFS3_OK.serialize(out);
            context.vfs.write_xdr_fh(fid, out);
            let _ = obj_opt.map(post_op_attr::attributes).unwrap_or(post_op_attr::Void).serialize(out);
            let _ = dir_opt.map(post_op_attr::attributes).unwrap_or(post_op_attr::Void).serialize(out);
        },
        Err(stat) => {
            let dir_attr = context
                .vfs
                .try_getattr_sync(dirid)
                .and_then(|r| r.ok())
                .map(post_op_attr::attributes)
                .unwrap_or(post_op_attr::Void);
            let _ = write_success_reply_header(xid, out);
            let _ = stat.serialize(out);
            let _ = dir_attr.serialize(out);
        },
    }
    Some(Ok(()))
}

#[inline]
fn sync_read(xid: u32, args: &[u8], out: &mut Vec<u8>, context: &RPCContext<'_>) -> Option<Result<(), anyhow::Error>> {
    let mut off = 0usize;
    let fh = read_opaque(args, &mut off)?;
    let offset = read_be_u64(args, &mut off)?;
    let count = read_be_u32(args, &mut off)?;
    if off != args.len() {
        return None;
    }
    let id = match context.vfs.fh_bytes_to_id(fh) {
        Ok(id) => id,
        Err(stat) => {
            let mut pkt = [0u8; 32];
            pkt[0..4].copy_from_slice(&xid.to_be_bytes());
            pkt[7] = 1;
            pkt[24..28].copy_from_slice(&(stat as u32).to_be_bytes());
            out.extend_from_slice(&pkt);
            return Some(Ok(()));
        },
    };
    if offset > i64::MAX as u64 {
        let mut pkt = [0u8; 32];
        pkt[0..4].copy_from_slice(&xid.to_be_bytes());
        pkt[7] = 1;
        pkt[24..28].copy_from_slice(&(nfsstat3::NFS3ERR_INVAL as u32).to_be_bytes());
        out.extend_from_slice(&pkt);
        return Some(Ok(()));
    }
    let clamped = count.min(MAX_NFS_READ_COUNT);
    let reply_start = out.len();
    out.reserve(clamped as usize + 160);
    let mut hdr = [0u8; 28];
    hdr[0..4].copy_from_slice(&xid.to_be_bytes());
    hdr[7] = 1;
    out.extend_from_slice(&hdr);
    let meta_pos = out.len();
    out.extend_from_slice(&[0u8; 100]);

    let Some(res) = context.vfs.try_read_into_sync(id, offset, clamped, out) else {
        out.truncate(reply_start);
        return None;
    };
    match res {
        Ok((bytes_read, eof, attr_opt)) => {
            let count_u32 = bytes_read as u32;
            let eof_u32 = eof as u32;
            if let Some(fattr) = attr_opt {
                out[meta_pos..meta_pos + 4].copy_from_slice(&1u32.to_be_bytes());
                encode_fattr3_into(&fattr, &mut out[meta_pos + 4..meta_pos + 88]);
                out[meta_pos + 88..meta_pos + 92].copy_from_slice(&count_u32.to_be_bytes());
                out[meta_pos + 92..meta_pos + 96].copy_from_slice(&eof_u32.to_be_bytes());
                out[meta_pos + 96..meta_pos + 100].copy_from_slice(&count_u32.to_be_bytes());
            } else {
                let data_start = meta_pos + 100;
                let data_end = out.len();
                out.copy_within(data_start..data_end, meta_pos + 16);
                out.truncate(meta_pos + 16 + bytes_read);
                out[meta_pos..meta_pos + 4].copy_from_slice(&0u32.to_be_bytes());
                out[meta_pos + 4..meta_pos + 8].copy_from_slice(&count_u32.to_be_bytes());
                out[meta_pos + 8..meta_pos + 12].copy_from_slice(&eof_u32.to_be_bytes());
                out[meta_pos + 12..meta_pos + 16].copy_from_slice(&count_u32.to_be_bytes());
            }
            let pad = (4 - (bytes_read & 3)) & 3;
            if pad > 0 {
                out.extend_from_slice(&[0u8; 4][..pad]);
            }
        },
        Err(stat) => {
            out.truncate(reply_start);
            let obj_attr = context
                .vfs
                .try_getattr_sync(id)
                .and_then(|r| r.ok())
                .map(post_op_attr::attributes)
                .unwrap_or(post_op_attr::Void);
            let _ = write_success_reply_header(xid, out);
            let _ = stat.serialize(out);
            let _ = obj_attr.serialize(out);
        },
    }
    Some(Ok(()))
}

#[inline]
fn sync_write(xid: u32, args: &[u8], out: &mut Vec<u8>, context: &RPCContext<'_>) -> Option<Result<(), anyhow::Error>> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        return None;
    }
    let mut off = 0usize;
    let fh = read_opaque(args, &mut off)?;
    let offset = read_be_u64(args, &mut off)?;
    let count = read_be_u32(args, &mut off)?;
    let stable_raw = read_be_u32(args, &mut off)?;
    let opaque_len = read_be_u32(args, &mut off)? as usize;
    let pad = (4 - (opaque_len & 3)) & 3;
    let end = off.checked_add(opaque_len)?.checked_add(pad)?;
    if end != args.len() || opaque_len < count as usize {
        return None;
    }
    if pad > 0 && args[off + opaque_len..end].iter().any(|&b| b != 0) {
        return None;
    }
    let stable = stable_how::from_u32(stable_raw)?;
    if count > MAX_NFS_WRITE_COUNT || offset > i64::MAX as u64 {
        return None; // Fall back to nfsproc3_write to emit NFS3ERR_FBIG
    }
    offset.checked_add(count as u64)?;
    let id = context.vfs.fh_bytes_to_id(fh).ok()?;
    let data = &args[off..off + count as usize];
    let res = context.vfs.try_write_with_wcc_sync(id, offset, data, stable)?;
    match res {
        Ok((pre, fattr, committed)) => {
            let _ = write_success_reply_header(xid, out);
            let _ = nfsstat3::NFS3_OK.serialize(out);
            let _ = wcc_data {
                before: pre,
                after: post_op_attr::attributes(fattr),
            }
            .serialize(out);
            out.extend_from_slice(&count.to_be_bytes());
            out.extend_from_slice(&(committed as u32).to_be_bytes());
            out.extend_from_slice(&context.vfs.serverid());
        },
        Err(stat) => {
            let pre = context
                .vfs
                .try_getattr_sync(id)
                .and_then(|r| r.ok())
                .map(|v| super::to_pre_op_attr(&v))
                .unwrap_or(nfs::pre_op_attr::Void);
            let _ = write_success_reply_header(xid, out);
            let _ = stat.serialize(out);
            let _ = wcc_data {
                before: pre,
                after: post_op_attr::Void,
            }
            .serialize(out);
        },
    }
    Some(Ok(()))
}

#[inline]
fn sync_readdirplus(xid: u32, args: &[u8], out: &mut Vec<u8>, context: &RPCContext<'_>) -> Option<Result<(), anyhow::Error>> {
    let mut off = 0usize;
    let dir_fh = read_opaque(args, &mut off)?;
    let cookie = read_be_u64(args, &mut off)?;
    let verf = args.get(off..off + 8)?;
    off += 8;
    if cookie != 0 && verf != [0u8; 8] {
        return None; // Let async handler check exact cookieverf
    }
    let dircount = read_be_u32(args, &mut off)? as usize;
    let maxcount = read_be_u32(args, &mut off)? as usize;
    if off != args.len() {
        return None;
    }
    let dirid = context.vfs.fh_bytes_to_id(dir_fh).ok()?;
    let res = context
        .vfs
        .try_readdirplus_into_sync(dirid, cookie, dircount, maxcount, xid, out)?;
    if let Err(stat) = res {
        let dir_attr = context
            .vfs
            .try_getattr_sync(dirid)
            .and_then(|r| r.ok())
            .filter(|a| !(matches!(stat, nfsstat3::NFS3ERR_NOTDIR) && matches!(a.ftype, nfs::ftype3::NF3DIR)))
            .map(post_op_attr::attributes)
            .unwrap_or(post_op_attr::Void);
        let _ = write_success_reply_header(xid, out);
        let _ = stat.serialize(out);
        let _ = dir_attr.serialize(out);
    }
    Some(Ok(()))
}
