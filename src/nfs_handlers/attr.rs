use std::io::{Cursor, Read, Write};

use tracing::{debug, error, warn};

use super::{read_opaque_slice, to_pre_op_attr, validate_sattr_times};
use crate::context::RPCContext;
use crate::nfs;
use crate::rpc::*;
use crate::vfs::VFSCapabilities;
use crate::xdr::*;

const ACCESS3_READ: u32 = 0x0001;
const ACCESS3_LOOKUP: u32 = 0x0002;
const ACCESS3_MODIFY: u32 = 0x0004;
const ACCESS3_EXTEND: u32 = 0x0008;
const ACCESS3_DELETE: u32 = 0x0010;
const ACCESS3_EXECUTE: u32 = 0x0020;
const ACCESS3_ALL_DEFINED: u32 = 0x003F;

#[allow(non_camel_case_types)]
#[derive(Copy, Clone, Debug, Default)]
#[repr(u32)]
pub enum sattrguard3 {
    #[default]
    Void,
    obj_ctime(nfs::nfstime3),
}
xdr_bool_union!(sattrguard3, obj_ctime, nfs::nfstime3);

#[allow(non_camel_case_types)]
#[derive(Clone, Debug, Default)]
struct SETATTR3args {
    object: nfs::nfs_fh3,
    new_attribute: nfs::sattr3,
    guard: sattrguard3,
}
xdr_struct!(SETATTR3args, object, new_attribute, guard);

pub async fn nfsproc3_getattr(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let fh_bytes = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    debug!("nfsproc3_getattr({:?}, len={}) ", xid, fh_bytes.len());

    let id = match context.vfs.fh_bytes_to_id(fh_bytes) {
        Ok(id) => id,
        Err(stat) => {
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
            return Ok(());
        },
    };
    match context.vfs.getattr(id).await {
        Ok(fh) => {
            debug!(" {:?} --> {:?}", xid, fh);
            write_success_reply_header(xid, output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            fh.serialize(output)?;
        },
        Err(stat) => {
            error!("getattr error {:?} --> {:?}", xid, stat);
            write_success_reply_header(xid, output)?;
            stat.serialize(output)?;
        },
    }
    Ok(())
}

pub async fn nfsproc3_setattr(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        make_success_reply(xid).serialize(output)?;
        nfs::nfsstat3::NFS3ERR_ROFS.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }
    let mut args = SETATTR3args::default();
    args.deserialize(input)?;
    debug!("nfsproc3_setattr({:?},{:?}) ", xid, args);

    if validate_sattr_times(&args.new_attribute).is_err() {
        make_success_reply(xid).serialize(output)?;
        nfs::nfsstat3::NFS3ERR_INVAL.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }

    let id = match context.vfs.fh_to_id(&args.object) {
        Ok(id) => id,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };

    let pre_fattr = match context.vfs.getattr(id).await {
        Ok(v) => v,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };
    let pre_op_attr = to_pre_op_attr(&pre_fattr);

    if let sattrguard3::obj_ctime(c) = args.guard {
        if c.seconds != pre_fattr.ctime.seconds || c.nseconds != pre_fattr.ctime.nseconds {
            let wcc_res = nfs::wcc_data {
                before: pre_op_attr,
                after: nfs::post_op_attr::attributes(pre_fattr),
            };
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3ERR_NOT_SYNC.serialize(output)?;
            wcc_res.serialize(output)?;
            return Ok(());
        }
    }

    match context.vfs.setattr(id, args.new_attribute).await {
        Ok(post_op_attr) => {
            debug!(" setattr success {:?} --> {:?}", xid, post_op_attr);
            let wcc_res = nfs::wcc_data {
                before: pre_op_attr,
                after: nfs::post_op_attr::attributes(post_op_attr),
            };
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            wcc_res.serialize(output)?;
        },
        Err(stat) => {
            error!("setattr error {:?} --> {:?}", xid, stat);
            let after = context
                .vfs
                .getattr(id)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            let wcc_res = nfs::wcc_data {
                before: pre_op_attr,
                after,
            };
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            wcc_res.serialize(output)?;
        },
    }
    Ok(())
}

pub async fn nfsproc3_access(
    xid: u32,
    input: &mut Cursor<&[u8]>,
    output: &mut Vec<u8>,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let fh_bytes = read_opaque_slice(input, MAX_XDR_OPAQUE_LEN)?;
    let mut access: u32 = 0;
    access.deserialize(input)?;
    debug!("nfsproc3_access({:?},len={},{:?})", xid, fh_bytes.len(), access);

    let id = match context.vfs.fh_bytes_to_id(fh_bytes) {
        Ok(id) => id,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };

    let fattr = match context.vfs.getattr(id).await {
        Ok(v) => v,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };
    let obj_attr = nfs::post_op_attr::attributes(fattr);

    access &= ACCESS3_ALL_DEFINED;
    if !matches!(fattr.ftype, nfs::ftype3::NF3DIR) {
        access &= !(ACCESS3_LOOKUP | ACCESS3_DELETE);
    }
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        access &= ACCESS3_READ | ACCESS3_LOOKUP | ACCESS3_EXECUTE;
    }
    let m = fattr.mode;
    if (m & 0o444) == 0 {
        access &= !ACCESS3_READ;
    }
    if (m & 0o222) == 0 {
        access &= !(ACCESS3_MODIFY | ACCESS3_EXTEND | ACCESS3_DELETE);
    }
    if (m & 0o111) == 0 {
        access &= !ACCESS3_EXECUTE;
    }
    debug!(" {:?} ---> {:?}", xid, access);
    make_success_reply(xid).serialize(output)?;
    nfs::nfsstat3::NFS3_OK.serialize(output)?;
    obj_attr.serialize(output)?;
    access.serialize(output)?;
    Ok(())
}
