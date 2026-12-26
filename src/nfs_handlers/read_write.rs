use std::io::{Cursor, Read, Write};

use num_traits::cast::FromPrimitive;
use tracing::{debug, error, warn};

use super::{read_opaque_slice, to_pre_op_attr};
use crate::context::RPCContext;
use crate::nfs;
use crate::rpc::*;
use crate::vfs::VFSCapabilities;
use crate::xdr::*;

/// Hard ceiling matching advertised `FSINFO.rtmax` (1 MiB) to prevent OOM from bogus huge `READ.count`.
const MAX_NFS_READ_COUNT: u32 = 1024 * 1024;
const MAX_NFS_WRITE_COUNT: u32 = 1024 * 1024;

#[allow(non_camel_case_types)]
#[derive(Debug, Default)]
struct WRITE3resok {
    file_wcc: nfs::wcc_data,
    count: nfs::count3,
    committed: nfs::stable_how,
    verf: nfs::writeverf3,
}
xdr_struct!(WRITE3resok, file_wcc, count, committed, verf);

#[allow(non_camel_case_types)]
#[derive(Debug, Default)]
struct COMMIT3resok {
    file_wcc: nfs::wcc_data,
    verf: nfs::writeverf3,
}
xdr_struct!(COMMIT3resok, file_wcc, verf);

/// Zero-copy, zero-allocation `NFSPROC3_READ`: borrows FH slice directly and streams file bytes
/// directly into the connection's hot `output` buffer via `vfs.read_into(...)`.
pub async fn nfsproc3_read(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let fh_bytes = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let mut offset: nfs::offset3 = 0;
    let mut count: nfs::count3 = 0;
    offset.deserialize(input)?;
    count.deserialize(input)?;
    debug!("nfsproc3_read({:?}, off={}, cnt={}) ", xid, offset, count);

    let id = match context.vfs.fh_bytes_to_id(fh_bytes) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };

    if offset > i64::MAX as u64 {
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_INVAL.serialize(output)?;
        nfs::post_op_attr::Void.serialize(output)?;
        return Ok(());
    }
    let clamped_count = count.min(MAX_NFS_READ_COUNT);
    let reply_start = output.len();
    output.reserve(clamped_count as usize + 160);
    write_success_reply_header(xid, output)?;
    nfs::nfsstat3::NFS3_OK.serialize(output)?;
    // Reserve 100 bytes: post_op_attr(4 + 84) + count(4) + eof(4) + opaque_len(4)
    let meta_pos = output.len();
    output.extend_from_slice(&[0u8; 100]);

    match context.vfs.read_into(id, offset, clamped_count, output).await {
        Ok((bytes_read, eof, attr_opt)) => {
            let count_u32 = bytes_read as u32;
            let eof_u32 = eof as u32;
            if let Some(fattr) = attr_opt {
                output[meta_pos..meta_pos + 4].copy_from_slice(&1u32.to_be_bytes());
                let mut cur = Cursor::new(&mut output[meta_pos + 4..meta_pos + 88]);
                fattr.serialize(&mut cur)?;
                output[meta_pos + 88..meta_pos + 92].copy_from_slice(&count_u32.to_be_bytes());
                output[meta_pos + 92..meta_pos + 96].copy_from_slice(&eof_u32.to_be_bytes());
                output[meta_pos + 96..meta_pos + 100].copy_from_slice(&count_u32.to_be_bytes());
            } else {
                let data_start = meta_pos + 100;
                let data_end = output.len();
                output.copy_within(data_start..data_end, meta_pos + 16);
                output.truncate(meta_pos + 16 + bytes_read);
                output[meta_pos..meta_pos + 4].copy_from_slice(&0u32.to_be_bytes());
                output[meta_pos + 4..meta_pos + 8].copy_from_slice(&count_u32.to_be_bytes());
                output[meta_pos + 8..meta_pos + 12].copy_from_slice(&eof_u32.to_be_bytes());
                output[meta_pos + 12..meta_pos + 16].copy_from_slice(&count_u32.to_be_bytes());
            }
            let pad = (4 - (bytes_read & 3)) & 3;
            if pad > 0 {
                output.extend_from_slice(&[0u8; 4][..pad]);
            }
        },
        Err(stat) => {
            output.truncate(reply_start);
            error!("read error {:?} --> {:?}", xid, stat);
            let obj_attr = context
                .vfs
                .getattr(id)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            obj_attr.serialize(output)?;
        },
    }
    Ok(())
}

/// Zero-copy, zero-allocation `NFSPROC3_WRITE`: borrows both FH and payload directly from the
/// incoming SunRPC frame buffer and merges WCC pre-op + write into a single `write_with_wcc` call.
pub async fn nfsproc3_write(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_ROFS.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }

    let fh_bytes = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let mut offset: nfs::offset3 = 0;
    let mut count: nfs::count3 = 0;
    let mut stable_raw: u32 = 0;
    let mut opaque_len: u32 = 0;
    offset.deserialize(input)?;
    count.deserialize(input)?;
    stable_raw.deserialize(input)?;
    opaque_len.deserialize(input)?;

    let pos = input.position() as usize;
    let slice = *input.get_ref();
    let opaque_usize = opaque_len as usize;
    let pad = (4 - (opaque_usize & 3)) & 3;
    let padded_end = pos
        .checked_add(opaque_usize)
        .and_then(|v| v.checked_add(pad))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "WRITE opaque overflow"))?;
    if padded_end > slice.len() {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated WRITE data").into());
    }
    if pad > 0 && slice[pos + opaque_usize..padded_end].iter().any(|&b| b != 0) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "non-zero WRITE XDR padding").into());
    }
    input.set_position(padded_end as u64);
    if padded_end != slice.len() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "trailing WRITE args bytes").into());
    }
    if opaque_usize < count as usize {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "WRITE opaque_len < count").into());
    }
    let Some(stable) = nfs::stable_how::from_u32(stable_raw) else {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid WRITE stable_how").into());
    };
    if count > MAX_NFS_WRITE_COUNT || offset > i64::MAX as u64 || offset.checked_add(count as u64).is_none() {
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_FBIG.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }

    let id = match context.vfs.fh_bytes_to_id(fh_bytes) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };

    let data_slice = &slice[pos..pos + count as usize];
    match context.vfs.write_with_wcc(id, offset, data_slice, stable).await {
        Ok((pre_obj_attr, fattr, committed)) => {
            debug!("write success {:?} --> {:?} ({:?})", xid, fattr, committed);
            let res = WRITE3resok {
                file_wcc: nfs::wcc_data {
                    before: pre_obj_attr,
                    after: nfs::post_op_attr::attributes(fattr),
                },
                count,
                committed,
                verf: context.vfs.serverid(),
            };
            write_success_reply_header(xid, output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            res.serialize(output)?;
        },
        Err(stat) => {
            error!("write error {:?} --> {:?}", xid, stat);
            let pre_obj_attr = context
                .vfs
                .getattr(id)
                .await
                .map(|v| to_pre_op_attr(&v))
                .unwrap_or(nfs::pre_op_attr::Void);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::wcc_data {
                before: pre_obj_attr,
                after: nfs::post_op_attr::Void,
            }
            .serialize(output)?;
        },
    }
    Ok(())
}

pub async fn nfsproc3_commit(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_ROFS.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }

    let fh_bytes = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let mut offset: nfs::offset3 = 0;
    let mut count: nfs::count3 = 0;
    offset.deserialize(input)?;
    count.deserialize(input)?;
    debug!("nfsproc3_commit({:?}, off={}, cnt={}) ", xid, offset, count);

    let id = match context.vfs.fh_bytes_to_id(fh_bytes) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };

    let pre_obj_attr = match context.vfs.getattr(id).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(_) => nfs::pre_op_attr::Void,
    };

    if offset > i64::MAX as u64 || (count > 0 && offset.checked_add(count as u64).is_none()) {
        write_success_reply_header(xid, output)?;
        nfs::nfsstat3::NFS3ERR_FBIG.serialize(output)?;
        nfs::wcc_data {
            before: pre_obj_attr,
            after: nfs::post_op_attr::Void,
        }
        .serialize(output)?;
        return Ok(());
    }

    match context.vfs.commit(id, offset, count).await {
        Ok(fattr) => {
            let res = COMMIT3resok {
                file_wcc: nfs::wcc_data {
                    before: pre_obj_attr,
                    after: nfs::post_op_attr::attributes(fattr),
                },
                verf: context.vfs.serverid(),
            };
            write_success_reply_header(xid, output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            res.serialize(output)?;
        },
        Err(stat) => {
            error!("commit error {:?} --> {:?}", xid, stat);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            nfs::wcc_data {
                before: pre_obj_attr,
                after: nfs::post_op_attr::Void,
            }
            .serialize(output)?;
        },
    }
    Ok(())
}
