use std::io::{Read, Write};

use byteorder::{ReadBytesExt, WriteBytesExt};
use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::cast::FromPrimitive;
use tracing::{debug, error, warn};

use super::{to_pre_op_attr, validate_sattr_times};
use crate::context::RPCContext;
use crate::nfs;
use crate::rpc::*;
use crate::vfs::VFSCapabilities;
use crate::xdr::*;

#[allow(non_camel_case_types)]
#[derive(Copy, Clone, Debug, Default, FromPrimitive, ToPrimitive)]
#[repr(u32)]
pub enum createmode3 {
    #[default]
    UNCHECKED = 0,
    GUARDED = 1,
    EXCLUSIVE = 2,
}
xdr_enum_serde!(createmode3);

#[allow(non_camel_case_types)]
#[derive(Debug, Default)]
struct MKDIR3args {
    dirops: nfs::diropargs3,
    attributes: nfs::sattr3,
}
xdr_struct!(MKDIR3args, dirops, attributes);

async fn write_wcc_err(
    xid: u32,
    stat: nfs::nfsstat3,
    wcc: nfs::wcc_data,
    output: &mut impl Write,
) -> Result<(), anyhow::Error> {
    make_success_reply(xid).serialize(output)?;
    stat.serialize(output)?;
    wcc.serialize(output)?;
    Ok(())
}

async fn write_rename_err(
    xid: u32,
    stat: nfs::nfsstat3,
    from_wcc: nfs::wcc_data,
    to_wcc: nfs::wcc_data,
    output: &mut impl Write,
) -> Result<(), anyhow::Error> {
    make_success_reply(xid).serialize(output)?;
    stat.serialize(output)?;
    from_wcc.serialize(output)?;
    to_wcc.serialize(output)?;
    Ok(())
}

pub async fn nfsproc3_create(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        return write_wcc_err(xid, nfs::nfsstat3::NFS3ERR_ROFS, nfs::wcc_data::default(), output).await;
    }

    let mut dirops = nfs::diropargs3::default();
    dirops.deserialize(input)?;
    let mut createhow = createmode3::default();
    createhow.deserialize(input)?;
    debug!("nfsproc3_create({:?}, {:?}, {:?}) ", xid, dirops, createhow);

    let mut target_attributes = nfs::sattr3::default();
    let mut exclusive_verf: nfs::createverf3 = [0u8; nfs::NFS3_CREATEVERFSIZE as usize];
    match createhow {
        createmode3::UNCHECKED | createmode3::GUARDED => {
            target_attributes.deserialize(input)?;
            if let Err(stat) = validate_sattr_times(&target_attributes) {
                return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await;
            }
        },
        createmode3::EXCLUSIVE => {
            exclusive_verf.deserialize(input)?;
            debug!("create exclusive verf={:?}", exclusive_verf);
        },
    }

    let dirid = match context.vfs.fh_to_id(&dirops.dir) {
        Ok(id) => id,
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };

    let pre_dir_attr = match context.vfs.getattr(dirid).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };

    let (fid, postopattr) = if matches!(createhow, createmode3::EXCLUSIVE) {
        let res = context.vfs.create_exclusive_with_verf(dirid, &dirops.name, exclusive_verf).await;
        let attr = match res {
            Ok(id) => context
                .vfs
                .getattr(id)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void),
            Err(_) => nfs::post_op_attr::Void,
        };
        (res, attr)
    } else if matches!(createhow, createmode3::GUARDED) {
        let res = context.vfs.create_guarded(dirid, &dirops.name, target_attributes).await;
        let attr = match res {
            Ok((_, fattr)) => nfs::post_op_attr::attributes(fattr),
            Err(_) => nfs::post_op_attr::Void,
        };
        (res.map(|x| x.0), attr)
    } else {
        let res = context.vfs.create(dirid, &dirops.name, target_attributes).await;
        let attr = match res {
            Ok((_, fattr)) => nfs::post_op_attr::attributes(fattr),
            Err(_) => nfs::post_op_attr::Void,
        };
        (res.map(|x| x.0), attr)
    };

    let post_dir_attr = context
        .vfs
        .getattr(dirid)
        .await
        .map(nfs::post_op_attr::attributes)
        .unwrap_or(nfs::post_op_attr::Void);
    let wcc_res = nfs::wcc_data {
        before: pre_dir_attr,
        after: post_dir_attr,
    };

    match fid {
        Ok(fid) => {
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            nfs::post_op_fh3::handle(context.vfs.id_to_fh(fid)).serialize(output)?;
            postopattr.serialize(output)?;
            wcc_res.serialize(output)?;
        },
        Err(e) => {
            error!("create error --> {:?}", e);
            write_wcc_err(xid, e, wcc_res, output).await?;
        },
    }
    Ok(())
}

async fn remove_impl(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
    is_rmdir: bool,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        return write_wcc_err(xid, nfs::nfsstat3::NFS3ERR_ROFS, nfs::wcc_data::default(), output).await;
    }

    let mut dirops = nfs::diropargs3::default();
    dirops.deserialize(input)?;
    debug!("nfsproc3_remove(rmdir={})({:?}, {:?}) ", is_rmdir, xid, dirops);

    let dirid = match context.vfs.fh_to_id(&dirops.dir) {
        Ok(id) => id,
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };

    let pre_dir_attr = match context.vfs.getattr(dirid).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };

    let res = if is_rmdir {
        context.vfs.rmdir(dirid, &dirops.name).await
    } else {
        context.vfs.remove(dirid, &dirops.name).await
    };

    let post_dir_attr = context
        .vfs
        .getattr(dirid)
        .await
        .map(nfs::post_op_attr::attributes)
        .unwrap_or(nfs::post_op_attr::Void);
    let wcc_res = nfs::wcc_data {
        before: pre_dir_attr,
        after: post_dir_attr,
    };

    match res {
        Ok(()) => {
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            wcc_res.serialize(output)?;
        },
        Err(e) => {
            error!("remove error {:?} --> {:?}", xid, e);
            write_wcc_err(xid, e, wcc_res, output).await?;
        },
    }
    Ok(())
}

pub async fn nfsproc3_remove(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    remove_impl(xid, input, output, context, false).await
}

pub async fn nfsproc3_rmdir(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    remove_impl(xid, input, output, context, true).await
}

pub async fn nfsproc3_rename(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        return write_rename_err(
            xid,
            nfs::nfsstat3::NFS3ERR_ROFS,
            nfs::wcc_data::default(),
            nfs::wcc_data::default(),
            output,
        )
        .await;
    }

    let mut fromdirops = nfs::diropargs3::default();
    let mut todirops = nfs::diropargs3::default();
    fromdirops.deserialize(input)?;
    todirops.deserialize(input)?;
    debug!("nfsproc3_rename({:?}, {:?}, {:?}) ", xid, fromdirops, todirops);

    let from_dirid = match context.vfs.fh_to_id(&fromdirops.dir) {
        Ok(id) => id,
        Err(stat) => {
            return write_rename_err(xid, stat, nfs::wcc_data::default(), nfs::wcc_data::default(), output).await;
        },
    };
    let to_dirid = match context.vfs.fh_to_id(&todirops.dir) {
        Ok(id) => id,
        Err(stat) => {
            return write_rename_err(xid, stat, nfs::wcc_data::default(), nfs::wcc_data::default(), output).await;
        },
    };

    let pre_from_dir_attr = match context.vfs.getattr(from_dirid).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => {
            return write_rename_err(xid, stat, nfs::wcc_data::default(), nfs::wcc_data::default(), output).await;
        },
    };
    let pre_to_dir_attr = match context.vfs.getattr(to_dirid).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => {
            let from_wcc = nfs::wcc_data {
                before: pre_from_dir_attr,
                after: nfs::post_op_attr::Void,
            };
            return write_rename_err(xid, stat, from_wcc, nfs::wcc_data::default(), output).await;
        },
    };

    let res = context
        .vfs
        .rename(from_dirid, &fromdirops.name, to_dirid, &todirops.name)
        .await;

    let post_from = context
        .vfs
        .getattr(from_dirid)
        .await
        .map(nfs::post_op_attr::attributes)
        .unwrap_or(nfs::post_op_attr::Void);
    let post_to = context
        .vfs
        .getattr(to_dirid)
        .await
        .map(nfs::post_op_attr::attributes)
        .unwrap_or(nfs::post_op_attr::Void);
    let from_wcc = nfs::wcc_data {
        before: pre_from_dir_attr,
        after: post_from,
    };
    let to_wcc = nfs::wcc_data {
        before: pre_to_dir_attr,
        after: post_to,
    };

    match res {
        Ok(()) => {
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            from_wcc.serialize(output)?;
            to_wcc.serialize(output)?;
        },
        Err(e) => {
            error!("rename error {:?} --> {:?}", xid, e);
            write_rename_err(xid, e, from_wcc, to_wcc, output).await?;
        },
    }
    Ok(())
}

pub async fn nfsproc3_mkdir(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        return write_wcc_err(xid, nfs::nfsstat3::NFS3ERR_ROFS, nfs::wcc_data::default(), output).await;
    }
    let mut args = MKDIR3args::default();
    args.deserialize(input)?;
    debug!("nfsproc3_mkdir({:?}, {:?}) ", xid, args);
    if let Err(stat) = validate_sattr_times(&args.attributes) {
        return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await;
    }

    let dirid = match context.vfs.fh_to_id(&args.dirops.dir) {
        Ok(id) => id,
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };
    let pre_dir_attr = match context.vfs.getattr(dirid).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };

    let res = context.vfs.mkdir_with_attr(dirid, &args.dirops.name, args.attributes).await;
    let post_dir_attr = context
        .vfs
        .getattr(dirid)
        .await
        .map(nfs::post_op_attr::attributes)
        .unwrap_or(nfs::post_op_attr::Void);
    let wcc_res = nfs::wcc_data {
        before: pre_dir_attr,
        after: post_dir_attr,
    };

    match res {
        Ok((fid, fattr)) => {
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            nfs::post_op_fh3::handle(context.vfs.id_to_fh(fid)).serialize(output)?;
            nfs::post_op_attr::attributes(fattr).serialize(output)?;
            wcc_res.serialize(output)?;
        },
        Err(e) => {
            debug!("mkdir error {:?} --> {:?}", xid, e);
            write_wcc_err(xid, e, wcc_res, output).await?;
        },
    }
    Ok(())
}
