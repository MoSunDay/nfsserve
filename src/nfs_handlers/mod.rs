#![allow(clippy::upper_case_acronyms)]
#![allow(dead_code)]

mod attr;
pub(crate) mod fast_sync;
mod dir;
mod fsinfo;
mod link;
mod mutate;
mod read_write;

use std::io::{Cursor, Read, Write};

use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::cast::FromPrimitive;
use tracing::{debug, warn};

use crate::context::RPCContext;
use crate::nfs;
use crate::rpc::*;
use crate::xdr::*;

#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
#[derive(Copy, Clone, Debug, FromPrimitive, ToPrimitive)]
enum NFSProgram {
    NFSPROC3_NULL = 0,
    NFSPROC3_GETATTR = 1,
    NFSPROC3_SETATTR = 2,
    NFSPROC3_LOOKUP = 3,
    NFSPROC3_ACCESS = 4,
    NFSPROC3_READLINK = 5,
    NFSPROC3_READ = 6,
    NFSPROC3_WRITE = 7,
    NFSPROC3_CREATE = 8,
    NFSPROC3_MKDIR = 9,
    NFSPROC3_SYMLINK = 10,
    NFSPROC3_MKNOD = 11,
    NFSPROC3_REMOVE = 12,
    NFSPROC3_RMDIR = 13,
    NFSPROC3_RENAME = 14,
    NFSPROC3_LINK = 15,
    NFSPROC3_READDIR = 16,
    NFSPROC3_READDIRPLUS = 17,
    NFSPROC3_FSSTAT = 18,
    NFSPROC3_FSINFO = 19,
    NFSPROC3_PATHCONF = 20,
    NFSPROC3_COMMIT = 21,
    INVALID = 22,
}

/// Returns true if an NFSv3 procedure is idempotent (safe to re-execute on retransmission).
pub fn is_idempotent_nfs_proc(proc_num: u32) -> bool {
    matches!(
        NFSProgram::from_u32(proc_num).unwrap_or(NFSProgram::INVALID),
        NFSProgram::NFSPROC3_NULL
            | NFSProgram::NFSPROC3_GETATTR
            | NFSProgram::NFSPROC3_LOOKUP
            | NFSProgram::NFSPROC3_ACCESS
            | NFSProgram::NFSPROC3_READLINK
            | NFSProgram::NFSPROC3_READ
            | NFSProgram::NFSPROC3_READDIR
            | NFSProgram::NFSPROC3_READDIRPLUS
            | NFSProgram::NFSPROC3_FSSTAT
            | NFSProgram::NFSPROC3_FSINFO
            | NFSProgram::NFSPROC3_PATHCONF
            | NFSProgram::NFSPROC3_COMMIT
    )
}

pub async fn handle_nfs(
    xid: u32,
    vers: u32,
    proc_id: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if vers != nfs::VERSION {
        warn!("Invalid NFS Version number {} != {}", vers, nfs::VERSION);
        prog_mismatch_reply_message(xid, nfs::VERSION).serialize(output)?;
        return Ok(());
    }
    let prog = NFSProgram::from_u32(proc_id).unwrap_or(NFSProgram::INVALID);

    match prog {
        NFSProgram::NFSPROC3_NULL => nfsproc3_null(xid, input, output)?,
        NFSProgram::NFSPROC3_GETATTR => attr::nfsproc3_getattr(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_SETATTR => attr::nfsproc3_setattr(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_LOOKUP => dir::nfsproc3_lookup(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_ACCESS => attr::nfsproc3_access(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_READLINK => link::nfsproc3_readlink(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_READ => read_write::nfsproc3_read(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_WRITE => read_write::nfsproc3_write(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_CREATE => mutate::nfsproc3_create(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_MKDIR => mutate::nfsproc3_mkdir(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_SYMLINK => link::nfsproc3_symlink(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_MKNOD => link::nfsproc3_mknod(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_REMOVE => mutate::nfsproc3_remove(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_RMDIR => mutate::nfsproc3_rmdir(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_RENAME => mutate::nfsproc3_rename(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_LINK => link::nfsproc3_link(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_READDIR => dir::nfsproc3_readdir(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_READDIRPLUS => dir::nfsproc3_readdirplus(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_FSSTAT => fsinfo::nfsproc3_fsstat(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_FSINFO => fsinfo::nfsproc3_fsinfo(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_PATHCONF => fsinfo::nfsproc3_pathconf(xid, input, output, context).await?,
        NFSProgram::NFSPROC3_COMMIT => read_write::nfsproc3_commit(xid, input, output, context).await?,
        _ => {
            warn!("Unimplemented message {:?}", prog);
            proc_unavail_reply_message(xid).serialize(output)?;
        },
    }
    Ok(())
}

pub fn nfsproc3_null(xid: u32, _: &mut impl Read, output: &mut impl Write) -> Result<(), anyhow::Error> {
    debug!("nfsproc3_null({:?}) ", xid);
    write_success_reply_header(xid, output)?;
    Ok(())
}

#[inline]
pub(super) fn to_pre_op_attr(attr: &nfs::fattr3) -> nfs::pre_op_attr {
    nfs::pre_op_attr::attributes(nfs::wcc_attr {
        size: attr.size,
        mtime: attr.mtime,
        ctime: attr.ctime,
    })
}

/// Zero-allocation XDR opaque/string slice reader directly borrowing from the RPC frame buffer.
#[inline]
pub(super) fn read_opaque_slice<'a>(
    input: &mut Cursor<&'a [u8]>,
    max_len: usize,
) -> std::io::Result<&'a [u8]> {
    let slice = *input.get_ref();
    let pos = input.position() as usize;
    if pos + 4 > slice.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated XDR opaque len",
        ));
    }
    let len = u32::from_be_bytes([slice[pos], slice[pos + 1], slice[pos + 2], slice[pos + 3]]) as usize;
    if len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "XDR opaque exceeds max length",
        ));
    }
    let data_start = pos + 4;
    let pad = (4 - (len & 3)) & 3;
    let end = data_start
        .checked_add(len)
        .and_then(|v| v.checked_add(pad))
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "XDR opaque overflow"))?;
    if end > slice.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "truncated XDR opaque body",
        ));
    }
    if pad > 0 && slice[data_start + len..end].iter().any(|&b| b != 0) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "non-zero XDR opaque padding",
        ));
    }
    input.set_position(end as u64);
    Ok(&slice[data_start..data_start + len])
}

/// Validates RFC 1813 `sattr3` client timestamps (`nseconds < 1_000_000_000`).
#[inline]
pub(super) fn validate_sattr_times(attr: &nfs::sattr3) -> Result<(), nfs::nfsstat3> {
    let bad_atime = matches!(
        attr.atime,
        nfs::set_atime::SET_TO_CLIENT_TIME(t) if t.nseconds >= 1_000_000_000
    );
    let bad_mtime = matches!(
        attr.mtime,
        nfs::set_mtime::SET_TO_CLIENT_TIME(t) if t.nseconds >= 1_000_000_000
    );
    if bad_atime || bad_mtime {
        Err(nfs::nfsstat3::NFS3ERR_INVAL)
    } else {
        Ok(())
    }
}
