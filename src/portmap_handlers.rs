use std::io::{Read, Write};

use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::cast::FromPrimitive;
use tracing::{debug, error};

use crate::context::RPCContext;
use crate::{mount, nfs, portmap};
use crate::rpc::*;
use crate::xdr::*;

#[allow(non_camel_case_types)]
#[allow(clippy::upper_case_acronyms)]
#[derive(Copy, Clone, Debug, FromPrimitive, ToPrimitive)]
enum PortmapProgram {
    PMAPPROC_NULL = 0,
    PMAPPROC_SET = 1,
    PMAPPROC_UNSET = 2,
    PMAPPROC_GETPORT = 3,
    PMAPPROC_DUMP = 4,
    PMAPPROC_CALLIT = 5,
    INVALID,
}

pub fn handle_portmap(
    xid: u32,
    vers: u32,
    proc_id: u32,
    input: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    if vers != portmap::VERSION {
        error!("Invalid Portmap Version number {} != {}", vers, portmap::VERSION);
        prog_mismatch_reply_message(xid, portmap::VERSION).serialize(output)?;
        return Ok(());
    }
    let prog = PortmapProgram::from_u32(proc_id).unwrap_or(PortmapProgram::INVALID);

    match prog {
        PortmapProgram::PMAPPROC_NULL => pmapproc_null(xid, input, output)?,
        PortmapProgram::PMAPPROC_GETPORT => pmapproc_getport(xid, input, output, context)?,
        PortmapProgram::PMAPPROC_DUMP => pmapproc_dump(xid, input, output, context)?,
        _ => {
            proc_unavail_reply_message(xid).serialize(output)?;
        },
    }
    Ok(())
}

pub fn pmapproc_null(xid: u32, _: &mut impl Read, output: &mut impl Write) -> Result<(), anyhow::Error> {
    debug!("pmapproc_null({:?}) ", xid);
    write_success_reply_header(xid, output)?;
    Ok(())
}

#[inline]
fn is_registered_mapping(m: &portmap::mapping) -> bool {
    m.prot == portmap::IPPROTO_TCP
        && matches!(
            (m.prog, m.vers),
            (nfs::PROGRAM, nfs::VERSION) | (mount::PROGRAM, mount::VERSION) | (portmap::PROGRAM, portmap::VERSION)
        )
}

/// Returns `local_port` ONLY for registered TCP services (NFS v3, MOUNT v3, PORTMAP v2);
/// returns `0` for all unregistered programs, versions, or UDP queries per RFC 1833.
pub fn pmapproc_getport(
    xid: u32,
    read: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    let mut mapping = portmap::mapping::default();
    mapping.deserialize(read)?;
    debug!("pmapproc_getport({:?}, {:?}) ", xid, mapping);
    write_success_reply_header(xid, output)?;
    let port = if is_registered_mapping(&mapping) {
        context.local_port as u32
    } else {
        0
    };
    debug!("\t{:?} --> {:?}", xid, port);
    port.serialize(output)?;
    Ok(())
}

/// Returns the list of registered TCP RPC programs (PORTMAP v2, MOUNT v3, NFS v3).
pub fn pmapproc_dump(
    xid: u32,
    _: &mut impl Read,
    output: &mut impl Write,
    context: &RPCContext<'_>,
) -> Result<(), anyhow::Error> {
    debug!("pmapproc_dump({:?}) ", xid);
    write_success_reply_header(xid, output)?;
    let port = context.local_port as u32;
    let mappings = [
        portmap::mapping {
            prog: portmap::PROGRAM,
            vers: portmap::VERSION,
            prot: portmap::IPPROTO_TCP,
            port,
        },
        portmap::mapping {
            prog: mount::PROGRAM,
            vers: mount::VERSION,
            prot: portmap::IPPROTO_TCP,
            port,
        },
        portmap::mapping {
            prog: nfs::PROGRAM,
            vers: nfs::VERSION,
            prot: portmap::IPPROTO_TCP,
            port,
        },
    ];
    for m in &mappings {
        true.serialize(output)?;
        m.serialize(output)?;
    }
    false.serialize(output)?;
    Ok(())
}
