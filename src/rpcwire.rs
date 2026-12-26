use std::io::{self, Cursor};
use std::sync::{Arc, Mutex};

use anyhow::anyhow;
use tokio::io::AsyncReadExt;
use tokio::net::tcp::OwnedReadHalf;
use tracing::{debug, trace, warn};

use crate::context::{ConnectionContext, RPCContext};
use crate::rpc::*;
use crate::transaction_tracker::TransactionDecision;
use crate::xdr::{MAX_XDR_OPAQUE_LEN, XDR};
use crate::{mount, mount_handlers, nfs, nfs_handlers, portmap, portmap_handlers};

const NFS_ACL_PROGRAM: u32 = 100227;
const NFS_ID_MAP_PROGRAM: u32 = 100270;
const NFS_METADATA_PROGRAM: u32 = 200024;

/// Maximum assembled SunRPC record size accepted from a peer (16 MiB + 64 KiB header headroom).
pub const MAX_RPC_RECORD_SIZE: usize = MAX_XDR_OPAQUE_LEN + 65_536;
/// Maximum record-marking fragments per SunRPC record (blocks infinite 0-byte fragment DoS).
pub const MAX_FRAGMENTS_PER_RECORD: usize = 256;

const SMALL_BUF_CAP: usize = 4096;
const LARGE_BUF_THRESHOLD: usize = 32 * 1024;
const MAX_POOLED_BUF_CAP: usize = 2 * 1024 * 1024;
const MAX_SMALL_POOL: usize = 32;
const MAX_LARGE_POOL: usize = 8;

/// Lightweight per-connection `Vec<u8>` buffer pool used by the async slow-path fallback.
pub struct BufferPool {
    small: Mutex<Vec<Vec<u8>>>,
    large: Mutex<Vec<Vec<u8>>>,
}

impl BufferPool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            small: Mutex::new(Vec::with_capacity(MAX_SMALL_POOL)),
            large: Mutex::new(Vec::with_capacity(MAX_LARGE_POOL)),
        })
    }

    #[inline]
    pub fn take(&self, large_hint: bool) -> Vec<u8> {
        if large_hint {
            if let Some(mut v) = self.large.lock().unwrap_or_else(|e| e.into_inner()).pop() {
                v.clear();
                return v;
            }
            return Vec::with_capacity(128 * 1024);
        }
        if let Some(mut v) = self.small.lock().unwrap_or_else(|e| e.into_inner()).pop() {
            v.clear();
            return v;
        }
        Vec::with_capacity(SMALL_BUF_CAP)
    }

    #[inline]
    pub fn recycle(&self, mut buf: Vec<u8>) {
        let cap = buf.capacity();
        if cap == 0 || cap > MAX_POOLED_BUF_CAP {
            return;
        }
        buf.clear();
        if cap >= LARGE_BUF_THRESHOLD {
            let mut pool = self.large.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < MAX_LARGE_POOL {
                pool.push(buf);
            }
        } else {
            let mut pool = self.small.lock().unwrap_or_else(|e| e.into_inner());
            if pool.len() < MAX_SMALL_POOL {
                pool.push(buf);
            }
        }
    }
}

struct ParsedCall<'a> {
    xid: u32,
    rpcvers: u32,
    prog: u32,
    vers: u32,
    proc_id: u32,
    cred_flavor: u32,
    cred_body: &'a [u8],
    verf_flavor: u32,
    verf_len: usize,
    args_offset: usize,
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Zero-allocation SunRPC CALL header parser directly over the incoming record slice.
#[inline]
fn parse_rpc_call_fast(record: &[u8]) -> Result<ParsedCall<'_>, anyhow::Error> {
    if record.len() < 40 {
        return Err(anyhow!("Truncated RPC header"));
    }
    let xid = read_be_u32(record, 0).unwrap();
    let mtype = read_be_u32(record, 4).unwrap();
    if mtype != 0 {
        return Err(anyhow!("Bad RPC Call format"));
    }
    let rpcvers = read_be_u32(record, 8).unwrap();
    let prog = read_be_u32(record, 12).unwrap();
    let vers = read_be_u32(record, 16).unwrap();
    let proc_id = read_be_u32(record, 20).unwrap();
    let cred_flavor = read_be_u32(record, 24).unwrap();
    let cred_len = read_be_u32(record, 28).unwrap() as usize;
    if cred_len > 400 {
        return Err(anyhow!("RPC cred length exceeds 400 bytes"));
    }
    let cred_pad = (4 - (cred_len & 3)) & 3;
    let verf_off = 32usize
        .checked_add(cred_len)
        .and_then(|v| v.checked_add(cred_pad))
        .ok_or_else(|| anyhow!("RPC cred overflow"))?;
    if verf_off + 8 > record.len() {
        return Err(anyhow!("Truncated RPC verifier"));
    }
    if cred_pad > 0 && record[32 + cred_len..verf_off].iter().any(|&b| b != 0) {
        return Err(anyhow!("Non-zero RPC cred padding"));
    }
    let cred_body = &record[32..32 + cred_len];
    let verf_flavor = read_be_u32(record, verf_off).unwrap();
    let verf_len = read_be_u32(record, verf_off + 4).unwrap() as usize;
    if verf_len > 400 {
        return Err(anyhow!("RPC verf length exceeds 400 bytes"));
    }
    let verf_pad = (4 - (verf_len & 3)) & 3;
    let args_offset = (verf_off + 8)
        .checked_add(verf_len)
        .and_then(|v| v.checked_add(verf_pad))
        .ok_or_else(|| anyhow!("RPC verf overflow"))?;
    if args_offset > record.len() {
        return Err(anyhow!("Truncated RPC verifier body"));
    }
    if verf_pad > 0 && record[verf_off + 8 + verf_len..args_offset].iter().any(|&b| b != 0) {
        return Err(anyhow!("Non-zero RPC verf padding"));
    }
    Ok(ParsedCall {
        xid,
        rpcvers,
        prog,
        vers,
        proc_id,
        cred_flavor,
        cred_body,
        verf_flavor,
        verf_len,
        args_offset,
    })
}

/// Zero-allocation RFC 5531 `AUTH_UNIX` credentials validator returning `(uid, gid)`.
#[inline]
fn parse_auth_unix_fast(body: &[u8]) -> Option<(u32, u32)> {
    let _stamp = read_be_u32(body, 0)?;
    let name_len = read_be_u32(body, 4)? as usize;
    if name_len > 255 {
        return None;
    }
    let name_pad = (4 - (name_len & 3)) & 3;
    let uid_off = 8usize.checked_add(name_len)?.checked_add(name_pad)?;
    let uid = read_be_u32(body, uid_off)?;
    let gid = read_be_u32(body, uid_off + 4)?;
    let gids_len = read_be_u32(body, uid_off + 8)? as usize;
    if gids_len > 256 {
        return None;
    }
    let end = (uid_off + 12).checked_add(gids_len.checked_mul(4)?)?;
    if end != body.len() {
        return None;
    }
    Some((uid, gid))
}

#[inline]
fn is_idempotent_rpc(prog: u32, proc_id: u32) -> bool {
    (prog == nfs::PROGRAM && nfs_handlers::is_idempotent_nfs_proc(proc_id))
        || prog == portmap::PROGRAM
        || (prog == mount::PROGRAM && (proc_id == 0 || proc_id == 5))
}

/// Pure synchronous straight-line RPC fast path for hot NFSv3 procedures.
/// Executes with ZERO `Future`, ZERO `Pin`, ZERO `Box<dyn Future>`, and ZERO heap allocations.
/// Returns `None` for any non-hot procedure, malformed input, or async-only VFS to fall back seamlessly.
#[inline]
pub fn try_handle_rpc_sync(
    record: &[u8],
    conn: &ConnectionContext,
    out_buf: &mut Vec<u8>,
) -> Option<Result<bool, anyhow::Error>> {
    let call = parse_rpc_call_fast(record).ok()?;
    if call.rpcvers != 2 || call.prog != nfs::PROGRAM || call.vers != nfs::VERSION {
        return None;
    }
    if call.verf_flavor != 0 || call.verf_len != 0 {
        return None;
    }
    let mut context = RPCContext::from_conn(conn);
    match call.cred_flavor {
        0 => {
            if !call.cred_body.is_empty() {
                return None;
            }
        },
        1 => {
            let (uid, gid) = parse_auth_unix_fast(call.cred_body)?;
            context.auth_uid = uid;
            context.auth_gid = gid;
        },
        _ => return None,
    }

    let frame_start = out_buf.len();
    out_buf.extend_from_slice(&[0u8; 4]);

    let drc_guard = if nfs_handlers::is_idempotent_nfs_proc(call.proc_id) {
        None
    } else if call.proc_id == 7 {
        match context.transaction_tracker.begin(context.client_key, call.xid) {
            (TransactionDecision::Execute, guard) => guard,
            (TransactionDecision::Replay(cached), _) => {
                out_buf.extend_from_slice(&cached);
                return Some(patch_rm_header(out_buf, frame_start).map(|()| true));
            },
            (TransactionDecision::DropInProgress | TransactionDecision::DropCompleted, _) => {
                out_buf.truncate(frame_start);
                return Some(Ok(false));
            },
        }
    } else {
        out_buf.truncate(frame_start);
        return None;
    };

    let Some(res) = nfs_handlers::fast_sync::try_handle_nfs_sync(
        call.xid,
        call.proc_id,
        &record[call.args_offset..],
        out_buf,
        &context,
    ) else {
        out_buf.truncate(frame_start);
        return None;
    };

    match res {
        Ok(()) => {
            if let Some(guard) = drc_guard {
                guard.complete(Some(out_buf[frame_start + 4..].to_vec()));
            }
            Some(patch_rm_header(out_buf, frame_start).map(|()| true))
        },
        Err(e) => {
            out_buf.truncate(frame_start);
            Some(Err(e))
        },
    }
}

/// Processes a single SunRPC record directly into `out_buf` with zero header/auth allocations.
/// Returns `Ok(true)` if a reply was appended, `Ok(false)` if suppressed by DRC.
pub async fn handle_rpc_into(
    record: &[u8],
    conn: &ConnectionContext,
    out_buf: &mut Vec<u8>,
) -> Result<bool, anyhow::Error> {
    let call = parse_rpc_call_fast(record)?;
    let xid = call.xid;

    let frame_start = out_buf.len();
    out_buf.extend_from_slice(&[0u8; 4]); // Reserve 4B Record Marking header

    if call.rpcvers != 2 {
        warn!("Invalid RPC version {} != 2", call.rpcvers);
        rpc_vers_mismatch(xid).serialize(out_buf)?;
        patch_rm_header(out_buf, frame_start)?;
        return Ok(true);
    }

    let mut context = RPCContext::from_conn(conn);
    match call.cred_flavor {
        0 => {
            if !call.cred_body.is_empty() {
                warn!("Non-empty AUTH_NULL credentials (len={}), xid: {}", call.cred_body.len(), xid);
                auth_error_reply_message(xid, auth_stat::AUTH_BADCRED).serialize(out_buf)?;
                patch_rm_header(out_buf, frame_start)?;
                return Ok(true);
            }
        },
        1 => {
            let Some((uid, gid)) = parse_auth_unix_fast(call.cred_body) else {
                warn!("Malformed AUTH_UNIX credentials, xid: {}", xid);
                auth_error_reply_message(xid, auth_stat::AUTH_BADCRED).serialize(out_buf)?;
                patch_rm_header(out_buf, frame_start)?;
                return Ok(true);
            };
            context.auth_uid = uid;
            context.auth_gid = gid;
        },
        other => {
            warn!("Unsupported RPC auth flavor {}, xid: {}", other, xid);
            auth_error_reply_message(xid, auth_stat::AUTH_TOOWEAK).serialize(out_buf)?;
            patch_rm_header(out_buf, frame_start)?;
            return Ok(true);
        },
    }
    if call.verf_flavor != 0 || call.verf_len != 0 {
        warn!("Invalid RPC verifier flavor={} len={}, xid: {}", call.verf_flavor, call.verf_len, xid);
        auth_error_reply_message(xid, auth_stat::AUTH_BADVERF).serialize(out_buf)?;
        patch_rm_header(out_buf, frame_start)?;
        return Ok(true);
    }

    let drc_guard = if is_idempotent_rpc(call.prog, call.proc_id) {
        None
    } else {
        match context.transaction_tracker.begin(context.client_key, xid) {
            (TransactionDecision::Execute, guard) => guard,
            (TransactionDecision::Replay(cached), _) => {
                out_buf.extend_from_slice(&cached);
                patch_rm_header(out_buf, frame_start)?;
                return Ok(true);
            },
            (TransactionDecision::DropInProgress | TransactionDecision::DropCompleted, _) => {
                debug!("Retransmission suppressed, xid: {}, client: {}", xid, context.client_addr);
                out_buf.truncate(frame_start);
                return Ok(false);
            },
        }
    };

    let args_slice = &record[call.args_offset..];
    let mut input = Cursor::new(args_slice);
    let is_void_proc = (call.prog == nfs::PROGRAM && call.vers == nfs::VERSION && call.proc_id == 0)
        || (call.prog == mount::PROGRAM && call.vers == mount::VERSION && matches!(call.proc_id, 0 | 2 | 4 | 5))
        || (call.prog == portmap::PROGRAM && call.vers == portmap::VERSION && matches!(call.proc_id, 0 | 4));
    let res = if is_void_proc && !args_slice.is_empty() {
        Err(io::Error::new(io::ErrorKind::InvalidData, "trailing bytes on void RPC procedure").into())
    } else if call.prog == nfs::PROGRAM {
        nfs_handlers::handle_nfs(xid, call.vers, call.proc_id, &mut input, out_buf, &context).await
    } else if call.prog == portmap::PROGRAM {
        portmap_handlers::handle_portmap(xid, call.vers, call.proc_id, &mut input, out_buf, &context)
    } else if call.prog == mount::PROGRAM {
        mount_handlers::handle_mount(xid, call.vers, call.proc_id, &mut input, out_buf, &context).await
    } else if call.prog == NFS_ACL_PROGRAM
        || call.prog == NFS_ID_MAP_PROGRAM
        || call.prog == NFS_METADATA_PROGRAM
    {
        trace!("ignoring NFS_ACL/ID_MAP/METADATA call");
        prog_unavail_reply_message(xid).serialize(out_buf)?;
        Ok(())
    } else {
        warn!("Unknown RPC Program number {} != {}", call.prog, nfs::PROGRAM);
        prog_unavail_reply_message(xid).serialize(out_buf)?;
        Ok(())
    };
    let res = match res {
        Ok(()) if input.position() > 0 && (input.position() as usize) != args_slice.len() => {
            Err(io::Error::new(io::ErrorKind::InvalidData, "trailing unconsumed RPC arg bytes").into())
        },
        other => other,
    };

    match res {
        Ok(()) => {
            if let Some(guard) = drc_guard {
                guard.complete(Some(out_buf[frame_start + 4..].to_vec()));
            }
            patch_rm_header(out_buf, frame_start)?;
            Ok(true)
        },
        Err(e) => {
            if e.downcast_ref::<io::Error>().is_some() {
                warn!("Malformed procedure args (GARBAGE_ARGS), xid: {}: {}", xid, e);
                out_buf.truncate(frame_start + 4);
                garbage_args_reply_message(xid).serialize(out_buf)?;
                patch_rm_header(out_buf, frame_start)?;
                return Ok(true);
            }
            out_buf.truncate(frame_start);
            Err(e)
        },
    }
}

/// Async slow-path helper: allocates/borrows a reply buffer from `pool` and returns it framed.
pub async fn handle_rpc_framed(
    record: &[u8],
    conn: Arc<ConnectionContext>,
    pool: &BufferPool,
) -> Result<Option<Vec<u8>>, anyhow::Error> {
    let large_hint = record.len() >= 24 && {
        let prog = u32::from_be_bytes([record[12], record[13], record[14], record[15]]);
        let proc_id = u32::from_be_bytes([record[20], record[21], record[22], record[23]]);
        prog == nfs::PROGRAM && matches!(proc_id, 6 | 16 | 17)
    };
    let mut out_buf = pool.take(large_hint);
    match handle_rpc_into(record, &conn, &mut out_buf).await {
        Ok(true) => Ok(Some(out_buf)),
        Ok(false) => {
            pool.recycle(out_buf);
            Ok(None)
        },
        Err(e) => {
            pool.recycle(out_buf);
            Err(e)
        },
    }
}

#[inline]
fn patch_rm_header(buf: &mut [u8], frame_start: usize) -> Result<(), anyhow::Error> {
    let payload_len = buf.len().saturating_sub(frame_start + 4);
    if payload_len >= (1 << 31) {
        return Err(anyhow!("RPC reply payload exceeds 2 GiB RM limit"));
    }
    let header = (payload_len as u32) | 0x8000_0000;
    buf[frame_start..frame_start + 4].copy_from_slice(&header.to_be_bytes());
    Ok(())
}

/// Zero-copy borrowed reference to a complete SunRPC record inside `RpcFrameReader`.
#[derive(Copy, Clone)]
pub enum FrameRef {
    Buffered(usize, usize),
    Assembled,
}

/// Zero-copy SunRPC Record Marking reader directly over `OwnedReadHalf`.
/// Parses multiple complete pipelined frames per `read_buf()` syscall with zero `.to_vec()` copies.
pub struct RpcFrameReader {
    reader: OwnedReadHalf,
    buf: Vec<u8>,
    pos: usize,
    assembled: Vec<u8>,
    frag_count: usize,
}

impl RpcFrameReader {
    pub fn new(reader: OwnedReadHalf) -> Self {
        Self {
            reader,
            buf: Vec::with_capacity(256 * 1024),
            pos: 0,
            assembled: Vec::new(),
            frag_count: 0,
        }
    }

    #[inline]
    pub fn slice(&self, frame: FrameRef) -> &[u8] {
        match frame {
            FrameRef::Buffered(start, end) => &self.buf[start..end],
            FrameRef::Assembled => &self.assembled,
        }
    }

    #[inline]
    pub fn has_buffered_bytes(&self) -> bool {
        self.pos < self.buf.len()
    }

    #[inline]
    pub fn has_partial_record(&self) -> bool {
        self.pos < self.buf.len() || !self.assembled.is_empty() || self.frag_count > 0
    }

    #[inline]
    pub fn maybe_reset(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            if self.buf.capacity() > 2 * 1024 * 1024 {
                self.buf.shrink_to(256 * 1024);
            }
        }
    }

    /// Tries to parse the next complete SunRPC record from already-buffered bytes without syscalls.
    pub fn try_pop_frame(&mut self) -> io::Result<Option<FrameRef>> {
        loop {
            let avail = self.buf.len() - self.pos;
            if avail < 4 {
                return Ok(None);
            }
            let hdr = u32::from_be_bytes([
                self.buf[self.pos],
                self.buf[self.pos + 1],
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
            ]);
            let is_last = (hdr & 0x8000_0000) != 0;
            let frag_len = (hdr & 0x7FFF_FFFF) as usize;

            let total_len = self
                .assembled
                .len()
                .checked_add(frag_len)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "RPC fragment length overflow"))?;
            if total_len > MAX_RPC_RECORD_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("RPC record size {total_len} exceeds limit {MAX_RPC_RECORD_SIZE}"),
                ));
            }
            if self.frag_count + 1 > MAX_FRAGMENTS_PER_RECORD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("RPC fragment count exceeds maximum {MAX_FRAGMENTS_PER_RECORD}"),
                ));
            }

            if avail < 4 + frag_len {
                return Ok(None);
            }

            let start = self.pos + 4;
            let end = start + frag_len;
            self.pos = end;
            self.frag_count += 1;

            if is_last && self.assembled.is_empty() {
                self.frag_count = 0;
                return Ok(Some(FrameRef::Buffered(start, end)));
            }
            self.assembled.extend_from_slice(&self.buf[start..end]);
            if is_last {
                self.frag_count = 0;
                return Ok(Some(FrameRef::Assembled));
            }
        }
    }

    /// Reads more bytes from the TCP socket into `self.buf`. Returns `Ok(false)` on clean EOF.
    pub async fn read_more(&mut self) -> io::Result<bool> {
        if self.pos > 0 {
            let rem = self.buf.len() - self.pos;
            if rem > 0 {
                self.buf.copy_within(self.pos.., 0);
            }
            self.buf.truncate(rem);
            self.pos = 0;
        }
        if self.buf.len() == self.buf.capacity() {
            let room = (MAX_RPC_RECORD_SIZE + 4).saturating_sub(self.buf.len());
            let grow = self.buf.capacity().max(65_536).min(room);
            if grow == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "RPC read buffer full"));
            }
            self.buf
                .try_reserve(grow)
                .map_err(|_| io::Error::new(io::ErrorKind::OutOfMemory, "RPC read buffer OOM"))?;
        }
        let n = self.reader.read_buf(&mut self.buf).await?;
        if n == 0 {
            return if self.buf.is_empty() && self.assembled.is_empty() && self.frag_count == 0 {
                Ok(false)
            } else {
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated RPC record"))
            };
        }
        Ok(true)
    }

    #[inline]
    pub fn clear_assembled(&mut self) {
        self.assembled.clear();
        if self.assembled.capacity() > 2 * 1024 * 1024 {
            self.assembled.shrink_to(0);
        }
    }
}
