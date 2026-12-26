use std::io::{Read, Write};

use tracing::{debug, warn};

use super::{to_pre_op_attr, validate_sattr_times};
use crate::context::RPCContext;
use crate::nfs;
use crate::rpc::*;
use crate::vfs::VFSCapabilities;
use crate::xdr::*;

#[allow(non_camel_case_types)]
#[derive(Debug, Default)]
struct SYMLINK3args {
    dirops: nfs::diropargs3,
    symlink: nfs::symlinkdata3,
}
xdr_struct!(SYMLINK3args, dirops, symlink);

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

pub async fn nfsproc3_symlink(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        return write_wcc_err(xid, nfs::nfsstat3::NFS3ERR_ROFS, nfs::wcc_data::default(), output).await;
    }
    let mut args = SYMLINK3args::default();
    args.deserialize(input)?;
    if let Err(stat) = validate_sattr_times(&args.symlink.symlink_attributes) {
        make_success_reply(xid).serialize(output)?;
        stat.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }
    debug!("nfsproc3_symlink({:?}, {:?}) ", xid, args);

    let dirid = match context.vfs.fh_to_id(&args.dirops.dir) {
        Ok(id) => id,
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };
    let pre_dir_attr = match context.vfs.getattr(dirid).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };

    let res = context
        .vfs
        .symlink(
            dirid,
            &args.dirops.name,
            &args.symlink.symlink_data,
            &args.symlink.symlink_attributes,
        )
        .await;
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
            debug!("symlink error --> {:?}", e);
            write_wcc_err(xid, e, wcc_res, output).await?;
        },
    }
    Ok(())
}

pub async fn nfsproc3_readlink(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let mut handle = nfs::nfs_fh3::default();
    handle.deserialize(input)?;
    debug!("nfsproc3_readlink({:?},{:?}) ", xid, handle);

    let id = match context.vfs.fh_to_id(&handle) {
        Ok(id) => id,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };
    let symlink_attr = match context.vfs.getattr(id).await {
        Ok(v) => nfs::post_op_attr::attributes(v),
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            return Ok(());
        },
    };
    match context.vfs.readlink(id).await {
        Ok(path) => {
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            symlink_attr.serialize(output)?;
            path.serialize(output)?;
        },
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            symlink_attr.serialize(output)?;
        },
    }
    Ok(())
}

#[allow(non_camel_case_types)]
#[derive(Debug, Default)]
struct LINK3args {
    file: nfs::nfs_fh3,
    link: nfs::diropargs3,
}
xdr_struct!(LINK3args, file, link);

pub async fn nfsproc3_link(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        warn!("No write capabilities.");
        make_success_reply(xid).serialize(output)?;
        nfs::nfsstat3::NFS3ERR_ROFS.serialize(output)?;
        nfs::post_op_attr::Void.serialize(output)?;
        nfs::wcc_data::default().serialize(output)?;
        return Ok(());
    }

    let mut args = LINK3args::default();
    args.deserialize(input)?;
    debug!("nfsproc3_link({:?}, {:?}) ", xid, args);

    let file_id = match context.vfs.fh_to_id(&args.file) {
        Ok(id) => id,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };
    let dir_id = match context.vfs.fh_to_id(&args.link.dir) {
        Ok(id) => id,
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };

    let pre_dir_attr = match context.vfs.getattr(dir_id).await {
        Ok(v) => to_pre_op_attr(&v),
        Err(stat) => {
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            nfs::post_op_attr::Void.serialize(output)?;
            nfs::wcc_data::default().serialize(output)?;
            return Ok(());
        },
    };

    match context.vfs.link(file_id, dir_id, &args.link.name).await {
        Ok(file_attr) => {
            let post_dir_attr = context
                .vfs
                .getattr(dir_id)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            make_success_reply(xid).serialize(output)?;
            nfs::nfsstat3::NFS3_OK.serialize(output)?;
            nfs::post_op_attr::attributes(file_attr).serialize(output)?;
            nfs::wcc_data {
                before: pre_dir_attr,
                after: post_dir_attr,
            }
            .serialize(output)?;
        },
        Err(stat) => {
            let file_attr = context
                .vfs
                .getattr(file_id)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            let post_dir_attr = context
                .vfs
                .getattr(dir_id)
                .await
                .map(nfs::post_op_attr::attributes)
                .unwrap_or(nfs::post_op_attr::Void);
            make_success_reply(xid).serialize(output)?;
            stat.serialize(output)?;
            file_attr.serialize(output)?;
            nfs::wcc_data {
                before: pre_dir_attr,
                after: post_dir_attr,
            }
            .serialize(output)?;
        },
    }
    Ok(())
}

/// RFC 1813 §3.3.11 `NFSPROC3_MKNOD`: validates XDR args, rejects RO with `NFS3ERR_ROFS`,
/// rejects non-special `ftype3` with `NFS3ERR_BADTYPE`, and refuses device/FIFO/socket creation
/// with `NFS3ERR_NOTSUPP` + `wcc_data` to prevent host special-file privilege escalation.
pub async fn nfsproc3_mknod(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let mut dirops = nfs::diropargs3::default();
    dirops.deserialize(input)?;
    let mut ftype_raw: u32 = 0;
    ftype_raw.deserialize(input)?;
    let is_badtype = match ftype_raw {
        3 | 4 => {
            let mut attr = nfs::sattr3::default();
            let mut spec = nfs::specdata3::default();
            attr.deserialize(input)?;
            spec.deserialize(input)?;
            let _ = validate_sattr_times(&attr);
            false
        },
        6 | 7 => {
            let mut attr = nfs::sattr3::default();
            attr.deserialize(input)?;
            let _ = validate_sattr_times(&attr);
            false
        },
        1 | 2 | 5 => true,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid MKNOD ftype3: {ftype_raw}"),
            )
            .into());
        },
    };
    debug!("nfsproc3_mknod({:?}, ftype={}) ", xid, ftype_raw);

    if !matches!(context.vfs.capabilities(), VFSCapabilities::ReadWrite) {
        return write_wcc_err(xid, nfs::nfsstat3::NFS3ERR_ROFS, nfs::wcc_data::default(), output).await;
    }
    let dirid = match context.vfs.fh_to_id(&dirops.dir) {
        Ok(id) => id,
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };
    let wcc = match context.vfs.getattr(dirid).await {
        Ok(v) => nfs::wcc_data {
            before: to_pre_op_attr(&v),
            after: nfs::post_op_attr::attributes(v),
        },
        Err(stat) => return write_wcc_err(xid, stat, nfs::wcc_data::default(), output).await,
    };
    let stat = if is_badtype {
        nfs::nfsstat3::NFS3ERR_BADTYPE
    } else {
        nfs::nfsstat3::NFS3ERR_NOTSUPP
    };
    write_wcc_err(xid, stat, wcc, output).await
}
