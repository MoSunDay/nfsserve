use std::io::Cursor;

use tracing::{debug, error, trace};

use super::read_opaque_slice;
use crate::context::RPCContext;
use crate::nfs;
use crate::rpc::*;
use crate::xdr::*;

#[inline]
fn xdr_opaque_wire_len(byte_len: usize) -> usize {
    4 + ((byte_len + 3) & !3)
}

#[inline]
fn readdir_envelope_bytes(dir_attr: &nfs::post_op_attr) -> usize {
    let attr_bytes = match dir_attr {
        nfs::post_op_attr::Void => 4,
        nfs::post_op_attr::attributes(_) => 88,
    };
    4 + attr_bytes + 8 + 4 + 4
}

pub async fn nfsproc3_lookup(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let dir_fh = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let name_bytes = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    debug!("nfsproc3_lookup({:?}, name_len={}) ", xid, name_bytes.len());

    let dirid = match context.vfs.fh_bytes_to_id(dir_fh) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };

    match context.vfs.lookup_bytes_with_attr(dirid, name_bytes).await {
        Ok((fid, obj_attr_opt, dir_attr_opt)) => {
            let obj_attr = obj_attr_opt
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            let dir_attr = dir_attr_opt
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            debug!("lookup success {:?} --> {:?}", xid, obj_attr);
            output.reserve(256);
            write_success_reply_header(xid, output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            context.vfs.write_xdr_fh(fid, output);
            obj_attr.serialize(output)?;
            dir_attr.serialize(output)?;
        },
        Err(stat) => {
            let dir_attr = context
                .vfs
                .getattr(dirid)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            debug!("lookup error {:?}(len={}) --> {:?}", xid, name_bytes.len(), stat);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            dir_attr.serialize(output)?;
        },
    }
    Ok(())
}

/// Zero-copy, single-pass `READDIRPLUS`: computes exact XDR entry wire length in O(1)
/// before serializing directly into `output` with zero intermediate `Vec` allocations.
pub async fn nfsproc3_readdirplus(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let dir_fh = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let mut cookie: nfs::cookie3 = 0;
    let mut cookieverf: nfs::cookieverf3 = [0u8; 8];
    let mut dircount: nfs::count3 = 0;
    let mut maxcount: nfs::count3 = 0;
    cookie.deserialize(input)?;
    cookieverf.deserialize(input)?;
    dircount.deserialize(input)?;
    maxcount.deserialize(input)?;
    debug!("nfsproc3_readdirplus({:?}, cookie={}, dc={}, mc={}) ", xid, cookie, dircount, maxcount);

    let dirid = match context.vfs.fh_bytes_to_id(dir_fh) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };

    if cookie != 0 && cookieverf != [0u8; 8] {
        match context.vfs.getattr(dirid).await {
            Ok(attr) if !matches!(attr.ftype, nfs::ftype3::NF3DIR) => {
                write_success_reply_header(xid, output)?;
                nfs::nfsstat3::NFS3ERR_NOTDIR.serialize(output)?;
                nfs::post_op_attr::attributes(attr).serialize(output)?;
                return Ok(());
            },
            Ok(attr) => {
                let dirversion = (((attr.mtime.seconds as u64) << 32) | (attr.mtime.nseconds as u64)).to_be_bytes();
                if cookieverf != dirversion {
                    write_success_reply_header(xid, output)?;
                    nfs::nfsstat3::NFS3ERR_BAD_COOKIE.serialize(output)?;
                    nfs::post_op_attr::attributes(attr).serialize(output)?;
                    return Ok(());
                }
            },
            Err(stat) => {
                write_success_reply_header(xid, output)?;
                stat.serialize(output)?;
                nfs::post_op_attr::Void.serialize(output)?;
                return Ok(());
            },
        }
    }

    if let Some(res) = context
        .vfs
        .readdirplus_into(dirid, cookie, dircount as usize, maxcount as usize, xid, output)
        .await
    {
        if let Err(stat) = res {
            let dir_attr = context
                .vfs
                .getattr(dirid)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            dir_attr.serialize(output)?;
        }
        return Ok(());
    }
    let dir_attr_maybe = context.vfs.getattr(dirid).await;
    match &dir_attr_maybe {
        Ok(attr) if !matches!(attr.ftype, nfs::ftype3::NF3DIR) => {
            write_success_reply_header(xid, output)?;
            nfs::nfsstat3::NFS3ERR_NOTDIR.serialize(output)?;
            nfs::post_op_attr::attributes(*attr).serialize(output)?;
            return Ok(());
        },
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
        _ => {},
    }
    let dir_attr = match dir_attr_maybe {
        Ok(v) => nfs::post_op_attr::attributes(v),
        Err(_) => nfs::post_op_attr::Void,
    };
    let dirversion = if let Ok(ref attr) = dir_attr_maybe {
        (((attr.mtime.seconds as u64) << 32) | (attr.mtime.nseconds as u64)).to_be_bytes()
    } else {
        nfs::cookieverf3::default()
    };

    let envelope = readdir_envelope_bytes(&dir_attr);
    let max_bytes = maxcount as usize;
    let max_dircount = dircount as usize;
    if max_bytes < envelope || max_dircount == 0 {
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_TOOSMALL.serialize(output)?;
        dir_attr.serialize(output)?;
        return Ok(());
    }

    let estimated_max_results = ((dircount / 16) as usize).clamp(1, 8192);
    match context.vfs.readdir(dirid, cookie, estimated_max_results).await {
        Ok(result) => {
            let mut fh_buf = Vec::with_capacity(16);
            let mut accumulated_dircount: usize = 0;
            let mut used_bytes: usize = envelope;
            let mut all_entries_written = true;
            let mut ctr: usize = 0;
            let mut header_written = false;
            let had_entries = !result.entries.is_empty();

            for entry in result.entries {
                context.vfs.id_to_fh_into(entry.fileid, &mut fh_buf);
                let name_len = entry.name.len();
                // list_bool(4) + fileid(8) + name + cookie(8) + attr(88) + fh_bool(4) + fh_opaque
                let entry_wire_bytes = 4 + 8 + xdr_opaque_wire_len(name_len) + 8 + 88 + 4 + xdr_opaque_wire_len(fh_buf.len());
                let added_dircount = 8 + 4 + name_len + 8;

                if used_bytes + entry_wire_bytes <= max_bytes && accumulated_dircount + added_dircount <= max_dircount {
                    if !header_written {
                        output.reserve(max_bytes.min(131_072) + 32);
                        write_success_reply_header(xid, output)?;
                        nfs::nfsstat3::NFS3_OK.serialize(output)?;
                        dir_attr.serialize(output)?;
                        dirversion.serialize(output)?;
                        header_written = true;
                    }
                    true.serialize(output)?;
                    entry.fileid.serialize(output)?;
                    entry.name.serialize(output)?;
                    entry.fileid.serialize(output)?;
                    true.serialize(output)?;
                    entry.attr.serialize(output)?;
                    true.serialize(output)?;
                    fh_buf.serialize(output)?;

                    ctr += 1;
                    used_bytes += entry_wire_bytes;
                    accumulated_dircount += added_dircount;
                } else {
                    trace!(" -- insufficient space. truncating");
                    all_entries_written = false;
                    break;
                }
            }

            if ctr == 0 && had_entries {
                write_success_reply_header(xid, output)?;
                nfs::nfsstat3::NFS3ERR_TOOSMALL.serialize(output)?;
                dir_attr.serialize(output)?;
                return Ok(());
            }

            if !header_written {
                write_success_reply_header(xid, output)?;
                nfs::nfsstat3::NFS3_OK.serialize(output)?;
                dir_attr.serialize(output)?;
                dirversion.serialize(output)?;
            }
            false.serialize(output)?;
            (all_entries_written && result.end).serialize(output)?;
            debug!("readdirplus {}, start {}, flushed {}, complete {}", dirid, cookie, ctr, all_entries_written);
        },
        Err(stat) => {
            error!("readdirplus error {:?} --> {:?} ", xid, stat);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            dir_attr.serialize(output)?;
        },
    }
    Ok(())
}

/// Zero-copy, single-pass `READDIR`: directly streams `entry3` into `output`.
pub async fn nfsproc3_readdir(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let dir_fh = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let mut cookie: nfs::cookie3 = 0;
    let mut cookieverf: nfs::cookieverf3 = [0u8; 8];
    let mut dircount: nfs::count3 = 0;
    cookie.deserialize(input)?;
    cookieverf.deserialize(input)?;
    dircount.deserialize(input)?;
    debug!("nfsproc3_readdir({:?}, cookie={}, dc={}) ", xid, cookie, dircount);

    let dirid = match context.vfs.fh_bytes_to_id(dir_fh) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };
    let dir_attr_maybe = context.vfs.getattr(dirid).await;
    match &dir_attr_maybe {
        Ok(attr) if !matches!(attr.ftype, nfs::ftype3::NF3DIR) => {
            write_success_reply_header(xid, output)?;
            nfs::nfsstat3::NFS3ERR_NOTDIR.serialize(output)?;
            nfs::post_op_attr::attributes(*attr).serialize(output)?;
            return Ok(());
        },
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
        _ => {},
    }
    let dir_attr = match dir_attr_maybe {
        Ok(v) => nfs::post_op_attr::attributes(v),
        Err(_) => nfs::post_op_attr::Void,
    };
    let dirversion = if let Ok(ref attr) = dir_attr_maybe {
        (((attr.mtime.seconds as u64) << 32) | (attr.mtime.nseconds as u64)).to_be_bytes()
    } else {
        nfs::cookieverf3::default()
    };

    if cookie != 0 && cookieverf != [0u8; 8] && cookieverf != dirversion {
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_BAD_COOKIE.serialize(output)?;
        dir_attr.serialize(output)?;
        return Ok(());
    }
    let envelope = readdir_envelope_bytes(&dir_attr);
    let max_bytes = dircount as usize;
    if max_bytes < envelope {
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_TOOSMALL.serialize(output)?;
        dir_attr.serialize(output)?;
        return Ok(());
    }

    let estimated_max_results = ((dircount / 16) as usize).clamp(1, 8192);
    match context
        .vfs
        .readdir_simple_from(dirid, cookie, estimated_max_results)
        .await
    {
        Ok(result) => {
            let mut used_bytes: usize = envelope;
            let mut all_entries_written = true;
            let mut ctr: usize = 0;
            let mut header_written = false;
            let had_entries = !result.entries.is_empty();

            for entry in result.entries {
                // list_bool(4) + fileid(8) + name + cookie(8)
                let entry_wire_bytes = 4 + 8 + xdr_opaque_wire_len(entry.name.len()) + 8;
                if used_bytes + entry_wire_bytes <= max_bytes {
                    if !header_written {
                        output.reserve(max_bytes.min(65_536) + 32);
                        write_success_reply_header(xid, output)?;
                        nfs::nfsstat3::NFS3_OK.serialize(output)?;
                        dir_attr.serialize(output)?;
                        dirversion.serialize(output)?;
                        header_written = true;
                    }
                    true.serialize(output)?;
                    entry.fileid.serialize(output)?;
                    entry.name.serialize(output)?;
                    entry.fileid.serialize(output)?;
                    ctr += 1;
                    used_bytes += entry_wire_bytes;
                } else {
                    trace!(" -- insufficient space. truncating");
                    all_entries_written = false;
                    break;
                }
            }

            if ctr == 0 && had_entries {
                write_success_reply_header(xid, output)?;
                nfs::nfsstat3::NFS3ERR_TOOSMALL.serialize(output)?;
                dir_attr.serialize(output)?;
                return Ok(());
            }

            if !header_written {
                write_success_reply_header(xid, output)?;
                nfs::nfsstat3::NFS3_OK.serialize(output)?;
                dir_attr.serialize(output)?;
                dirversion.serialize(output)?;
            }
            false.serialize(output)?;
            (all_entries_written && result.end).serialize(output)?;
            debug!("readdir {}, start {}, flushed {}, complete {}", dirid, cookie, ctr, all_entries_written);
        },
        Err(stat) => {
            error!("readdir error {:?} --> {:?} ", xid, stat);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            dir_attr.serialize(output)?;
        },
    }
    Ok(())
}
