use std::io::{Read, Write};

use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::cast::{FromPrimitive, ToPrimitive};
use tracing::{debug, warn};

use crate::context::RPCContext;
use crate::mount::{self, *};
use crate::rpc::*;
use crate::xdr::*;

#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
#[derive(Copy, Clone, Debug, FromPrimitive, ToPrimitive)]
enum MountProgram {
    MOUNTPROC3_NULL = 0,
    MOUNTPROC3_MNT = 1,
    MOUNTPROC3_DUMP = 2,
    MOUNTPROC3_UMNT = 3,
    MOUNTPROC3_UMNTALL = 4,
    MOUNTPROC3_EXPORT = 5,
    INVALID,
}

pub async fn handle_mount(
    xid: u32,
    vers: u32,
    proc_id: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if vers != mount::VERSION {
        warn!("Invalid Mount Version number {} != {}", vers, mount::VERSION);
        prog_mismatch_reply_message(xid, mount::VERSION).serialize(output)?;
        return Ok(());
    }
    let prog = MountProgram::from_u32(proc_id).unwrap_or(MountProgram::INVALID);

    match prog {
        MountProgram::MOUNTPROC3_NULL => mountproc3_null(xid, input, output)?,
        MountProgram::MOUNTPROC3_MNT => mountproc3_mnt(xid, input, output, context).await?,
        MountProgram::MOUNTPROC3_DUMP => mountproc3_dump(xid, input, output)?,
        MountProgram::MOUNTPROC3_UMNT => mountproc3_umnt(xid, input, output, context).await?,
        MountProgram::MOUNTPROC3_UMNTALL => mountproc3_umnt_all(xid, input, output, context).await?,
        MountProgram::MOUNTPROC3_EXPORT => mountproc3_export(xid, input, output, context)?,
        _ => {
            proc_unavail_reply_message(xid).serialize(output)?;
        },
    }
    Ok(())
}

pub fn mountproc3_null(xid: u32, _: &mut impl Read, output: &mut impl Write) -> Result<(), anyhow::Error> {
    debug!("mountproc3_null({:?}) ", xid);
    make_success_reply(xid).serialize(output)?;
    Ok(())
}

#[allow(non_camel_case_types)]
#[derive(Clone, Debug)]
struct mountres3_ok {
    fhandle: fhandle3,
    auth_flavors: Vec<u32>,
}
xdr_struct!(mountres3_ok, fhandle, auth_flavors);

fn strip_export_prefix<'a>(requested: &'a str, export_name: &str) -> Option<&'a str> {
    if export_name == "/" {
        return requested.strip_prefix('/');
    }
    let rest = requested.strip_prefix(export_name)?;
    if rest.is_empty() || rest.starts_with('/') {
        Some(rest)
    } else {
        None
    }
}

pub async fn mountproc3_mnt(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let mut path = dirpath::new();
    path.deserialize(input)?;
    if path.len() > mount::MNTPATHLEN as usize {
        make_success_reply(xid).serialize(output)?;
        mountstat3::MNT3ERR_NAMETOOLONG.serialize(output)?;
        return Ok(());
    }
    let Ok(utf8path) = std::str::from_utf8(&path) else {
        make_success_reply(xid).serialize(output)?;
        mountstat3::MNT3ERR_INVAL.serialize(output)?;
        return Ok(());
    };
    if utf8path.contains('\0') {
        make_success_reply(xid).serialize(output)?;
        mountstat3::MNT3ERR_INVAL.serialize(output)?;
        return Ok(());
    }
    debug!("mountproc3_mnt({:?},{:?}) ", xid, utf8path);
    let path = if let Some(rest) = strip_export_prefix(utf8path, context.export_name.as_str()) {
        let rest = rest.trim_start_matches('/').trim_end_matches('/').as_bytes();
        let mut new_path = Vec::with_capacity(rest.len() + 1);
        new_path.push(b'/');
        new_path.extend_from_slice(rest);
        new_path
    } else {
        debug!("{:?} --> no matching export", xid);
        make_success_reply(xid).serialize(output)?;
        mountstat3::MNT3ERR_NOENT.serialize(output)?;
        return Ok(());
    };
    if let Ok(fileid) = context.vfs.path_to_id(&path).await {
        match context.vfs.getattr(fileid).await {
            Ok(attr) if !matches!(attr.ftype, crate::nfs::ftype3::NF3DIR) => {
                make_success_reply(xid).serialize(output)?;
                mountstat3::MNT3ERR_NOTDIR.serialize(output)?;
                return Ok(());
            },
            Ok(_) => {},
            Err(e) => {
                let mstat = match e {
                    crate::nfs::nfsstat3::NFS3ERR_NOENT => mountstat3::MNT3ERR_NOENT,
                    crate::nfs::nfsstat3::NFS3ERR_ACCES => mountstat3::MNT3ERR_ACCES,
                    crate::nfs::nfsstat3::NFS3ERR_NOTDIR => mountstat3::MNT3ERR_NOTDIR,
                    _ => mountstat3::MNT3ERR_IO,
                };
                make_success_reply(xid).serialize(output)?;
                mstat.serialize(output)?;
                return Ok(());
            },
        }
        let response = mountres3_ok {
            fhandle: context.vfs.id_to_fh(fileid).data,
            auth_flavors: vec![
                auth_flavor::AUTH_NULL.to_u32().unwrap(),
                auth_flavor::AUTH_UNIX.to_u32().unwrap(),
            ],
        };
        debug!("{:?} --> {:?}", xid, response);
        if let Some(ref chan) = context.mount_signal {
            let _ = chan.try_send(true);
        }
        make_success_reply(xid).serialize(output)?;
        mountstat3::MNT3_OK.serialize(output)?;
        response.serialize(output)?;
    } else {
        debug!("{:?} --> MNT3ERR_NOENT", xid);
        make_success_reply(xid).serialize(output)?;
        mountstat3::MNT3ERR_NOENT.serialize(output)?;
    }
    Ok(())
}

pub fn mountproc3_export(
    xid: u32,
    _: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    debug!("mountproc3_export({:?}) ", xid);
    make_success_reply(xid).serialize(output)?;
    true.serialize(output)?;
    context.export_name.as_bytes().to_vec().serialize(output)?;
    false.serialize(output)?;
    false.serialize(output)?;
    Ok(())
}

pub async fn mountproc3_umnt(
    xid: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let mut path = dirpath::new();
    path.deserialize(input)?;
    let utf8path = std::str::from_utf8(&path).unwrap_or_default();
    debug!("mountproc3_umnt({:?},{:?}) ", xid, utf8path);
    if let Some(ref chan) = context.mount_signal {
        let _ = chan.try_send(false);
    }
    make_success_reply(xid).serialize(output)?;
    Ok(())
}

pub async fn mountproc3_umnt_all(
    xid: u32,
    _input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    debug!("mountproc3_umnt_all({:?}) ", xid);
    if let Some(ref chan) = context.mount_signal {
        let _ = chan.try_send(false);
    }
    make_success_reply(xid).serialize(output)?;
    Ok(())
}

pub fn mountproc3_dump(xid: u32, _: &mut impl Read, output: &mut impl Write) -> Result<(), anyhow::Error> {
    debug!("mountproc3_dump({:?}) ", xid);
    make_success_reply(xid).serialize(output)?;
    false.serialize(output)?; // empty mountlist (value_follows = false)
    Ok(())
}
