use std::collections::HashMap;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex as StdMutex;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Semaphore};
use tracing::{debug, error, info, warn};

use crate::context::ConnectionContext;
use crate::rpcwire::{handle_rpc_framed, handle_rpc_into, try_handle_rpc_sync, BufferPool, FrameRef, RpcFrameReader};
use crate::transaction_tracker::TransactionTracker;
use crate::vfs::NFSFileSystem;

const MAX_INFLIGHT_PER_CONN: usize = 128;
const WRITE_CHANNEL_CAP: usize = 256;
const MAX_WRITEV_BATCH: usize = 32;
const INLINE_FLUSH_THRESHOLD: usize = 256 * 1024;
const MAX_INLINE_BATCH_OPS: usize = 64;
const DEFAULT_MAX_CONNECTIONS: usize = 1024;
const DEFAULT_MAX_CONNS_PER_IP: usize = 128;
const MAX_RETAINED_OUT_BUF: usize = 2 * 1024 * 1024;
const DEFAULT_OUT_BUF_CAP: usize = 64 * 1024;
const DEFAULT_PARTIAL_READ_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

struct IpConnGuard {
    map: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl IpConnGuard {
    fn try_acquire(map: &Arc<StdMutex<HashMap<IpAddr, usize>>>, ip: IpAddr, limit: usize) -> Option<Self> {
        let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entry(ip).or_insert(0);
        if *entry >= limit {
            return None;
        }
        *entry += 1;
        Some(Self { map: Arc::clone(map), ip })
    }
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cnt) = guard.get_mut(&self.ip) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                guard.remove(&self.ip);
            }
        }
    }
}

/// A NFS Tcp Connection Handler
pub struct NFSTcpListener<T: NFSFileSystem + Send + Sync + 'static> {
    listener: TcpListener,
    port: u16,
    arcfs: Arc<T>,
    mount_signal: Option<mpsc::Sender<bool>>,
    export_name: Arc<String>,
    transaction_tracker: Arc<TransactionTracker>,
    conn_semaphore: Arc<Semaphore>,
    ip_conns: Arc<StdMutex<HashMap<IpAddr, usize>>>,
    max_conns_per_ip: usize,
    partial_read_timeout: Duration,
    write_timeout: Duration,
    idle_timeout: Duration,
}

pub fn generate_host_ip(hostnum: u16) -> String {
    format!("127.88.{}.{}", ((hostnum >> 8) & 0xFF) as u8, (hostnum & 0xFF) as u8)
}

async fn write_batch_vectored(writer: &mut OwnedWriteHalf, batch: &[Vec<u8>]) -> io::Result<()> {
    if batch.len() == 1 {
        return writer.write_all(&batch[0]).await;
    }
    let mut idx = 0usize;
    let mut off = 0usize;
    let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(batch.len());
    while idx < batch.len() {
        slices.clear();
        slices.push(IoSlice::new(&batch[idx][off..]));
        for buf in &batch[idx + 1..] {
            slices.push(IoSlice::new(buf));
        }
        let mut n = writer.write_vectored(&slices).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "failed to write RPC batch"));
        }
        while idx < batch.len() && n > 0 {
            let rem = batch[idx].len() - off;
            if n < rem {
                off += n;
                n = 0;
            } else {
                n -= rem;
                idx += 1;
                off = 0;
            }
        }
    }
    Ok(())
}

enum WriterMode {
    Direct(OwnedWriteHalf),
    Shared(Arc<Mutex<OwnedWriteHalf>>),
}

struct LazyWriter(Option<WriterMode>);

impl LazyWriter {
    #[inline]
    fn new(wh: OwnedWriteHalf) -> Self {
        Self(Some(WriterMode::Direct(wh)))
    }

    #[inline]
    async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        match self.0.as_mut().expect("writer active") {
            WriterMode::Direct(wh) => wh.write_all(buf).await,
            WriterMode::Shared(arc) => {
                let mut wh = arc.lock().await;
                wh.write_all(buf).await
            },
        }
    }

    fn ensure_shared(&mut self) -> Arc<Mutex<OwnedWriteHalf>> {
        match self.0.take().expect("writer active") {
            WriterMode::Direct(wh) => {
                let arc = Arc::new(Mutex::new(wh));
                self.0 = Some(WriterMode::Shared(Arc::clone(&arc)));
                arc
            },
            WriterMode::Shared(arc) => {
                self.0 = Some(WriterMode::Shared(Arc::clone(&arc)));
                arc
            },
        }
    }
}

struct AsyncPipelineState {
    pool: Arc<BufferPool>,
    sem: Arc<Semaphore>,
    tx: mpsc::Sender<Vec<u8>>,
    handle: tokio::task::JoinHandle<()>,
}

/// Processes an established TCP socket using a zero-spawn first-poll inline batching fast path
/// with lock-free direct writes and seamless fallback to bounded `tokio::spawn` + `writev`.
#[inline]
fn clear_and_maybe_shrink(buf: &mut Vec<u8>) {
    buf.clear();
    if buf.capacity() > MAX_RETAINED_OUT_BUF {
        buf.shrink_to(DEFAULT_OUT_BUF_CAP);
    }
}

async fn flush_with_timeout(writer: &mut LazyWriter, buf: &mut Vec<u8>, write_timeout: Duration) -> bool {
    let ok = match tokio::time::timeout(write_timeout, writer.write_all(buf)).await {
        Ok(Ok(())) => true,
        Ok(Err(e)) => { debug!("Socket write error: {:?}", e); false },
        Err(_) => { warn!("Socket write timed out after {:?}", write_timeout); false },
    };
    clear_and_maybe_shrink(buf);
    ok
}

async fn process_socket(
    socket: TcpStream,
    conn: Arc<ConnectionContext>,
    partial_read_timeout: Duration,
    write_timeout: Duration,
    idle_timeout: Duration,
) -> Result<(), anyhow::Error> {
    let _ = socket.set_nodelay(true);
    let (read_half, write_half) = socket.into_split();
    let mut writer = LazyWriter::new(write_half);

    let mut frame_reader = RpcFrameReader::new(read_half);
    let mut inline_out: Vec<u8> = Vec::with_capacity(64 * 1024);

    // Lazily initialized only if a VFS operation returns Poll::Pending while pipelined
    let mut async_state: Option<AsyncPipelineState> = None;
    let mut prefer_async_pipeline = false;

    loop {
        let mut batch_ops = 0usize;
        let mut read_err = false;

        loop {
            let frame = match frame_reader.try_pop_frame() {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(e) => {
                    debug!("RPC frame parse closed: {:?}", e);
                    read_err = true;
                    break;
                },
            };

            let record_slice = frame_reader.slice(frame);

            // If a slow async VFS is pipelining multiple buffered frames, spawn concurrently
            if prefer_async_pipeline && frame_reader.has_buffered_bytes() {
                if !inline_out.is_empty() && !flush_with_timeout(&mut writer, &mut inline_out, write_timeout).await {
                    read_err = true;
                    break;
                }
                let record_owned = record_slice.to_vec();
                if matches!(frame, FrameRef::Assembled) {
                    frame_reader.clear_assembled();
                }
                let st = async_state.get_or_insert_with(|| spawn_async_writer(writer.ensure_shared(), write_timeout));
                if st.tx.is_closed() {
                    read_err = true;
                    break;
                }
                let Ok(permit) = st.sem.clone().acquire_owned().await else {
                    read_err = true;
                    break;
                };
                let conn_c = Arc::clone(&conn);
                let pool_c = Arc::clone(&st.pool);
                let tx_c = st.tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    match handle_rpc_framed(&record_owned, conn_c, &pool_c).await {
                        Ok(Some(buf)) => {
                            let _ = tx_c.send(buf).await;
                        },
                        Ok(None) => {},
                        Err(e) => error!("RPC Error: {:?}", e),
                    }
                });
                continue;
            }

            // PURE SYNC STRAIGHT-LINE FAST PATH (0 Future, 0 Box, 0 Pin, 0 Waker, 0 alloc)
            let res = if let Some(sync_res) = try_handle_rpc_sync(record_slice, &conn, &mut inline_out) {
                prefer_async_pipeline = false;
                sync_res
            } else {
                // Flush already-completed replies before potentially awaiting a slow async op (avoid HoL stall)
                if prefer_async_pipeline && !inline_out.is_empty() {
                    if !flush_with_timeout(&mut writer, &mut inline_out, write_timeout).await {
                        read_err = true;
                        break;
                    }
                    batch_ops = 0;
                }
                // ZERO-SPAWN FIRST-POLL INLINE FALLBACK (seamless async VFS support)
                let mut fut = pin!(handle_rpc_into(record_slice, &conn, &mut inline_out));
                let first = {
                    let mut cx = Context::from_waker(Waker::noop());
                    fut.as_mut().poll(&mut cx)
                };
                match first {
                    Poll::Ready(r) => {
                        prefer_async_pipeline = false;
                        r
                    },
                    Poll::Pending => {
                        prefer_async_pipeline = true;
                        fut.await
                    },
                }
            };
            if matches!(frame, FrameRef::Assembled) {
                frame_reader.clear_assembled();
            }
            if let Err(e) = res {
                error!("RPC Error: {:?}", e);
            }

            batch_ops += 1;
            if inline_out.len() >= INLINE_FLUSH_THRESHOLD || batch_ops >= MAX_INLINE_BATCH_OPS {
                if !flush_with_timeout(&mut writer, &mut inline_out, write_timeout).await {
                    read_err = true;
                    break;
                }
                batch_ops = 0;
            }
        }

        if !inline_out.is_empty() && !read_err
            && !flush_with_timeout(&mut writer, &mut inline_out, write_timeout).await
        {
            read_err = true;
        }

        if read_err {
            break;
        }
        frame_reader.maybe_reset();

        if let Some(ref st) = async_state {
            if st.tx.is_closed() {
                break;
            }
        }

        let is_partial = frame_reader.has_partial_record();
        let timeout_dur = if is_partial { partial_read_timeout } else { idle_timeout };
        let read_res = match tokio::time::timeout(timeout_dur, frame_reader.read_more()).await {
            Ok(r) => r,
            Err(_) => {
                if is_partial {
                    warn!("Slowloris partial RPC frame timed out from {}", conn.client_addr);
                } else {
                    debug!("Idle RPC connection timed out from {}", conn.client_addr);
                }
                break;
            },
        };
        match read_res {
            Ok(true) => {},
            Ok(false) => break,
            Err(e) => {
                debug!("RPC socket read closed: {:?}", e);
                break;
            },
        }
    }

    if let Some(mut st) = async_state {
        drop(st.tx);
        if tokio::time::timeout(write_timeout, &mut st.handle).await.is_err() {
            st.handle.abort();
        }
    }
    Ok(())
}

fn spawn_async_writer(writer: Arc<Mutex<OwnedWriteHalf>>, write_timeout: Duration) -> AsyncPipelineState {
    let pool = BufferPool::new();
    let sem = Arc::new(Semaphore::new(MAX_INFLIGHT_PER_CONN));
    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(WRITE_CHANNEL_CAP);
    let writer_pool = Arc::clone(&pool);
    let handle = tokio::spawn(async move {
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(MAX_WRITEV_BATCH);
        while let Some(first) = reply_rx.recv().await {
            batch.push(first);
            while batch.len() < MAX_WRITEV_BATCH {
                match reply_rx.try_recv() {
                    Ok(next) => batch.push(next),
                    Err(_) => break,
                }
            }
            let res = {
                let mut wh = writer.lock().await;
                match tokio::time::timeout(write_timeout, write_batch_vectored(&mut wh, &batch)).await {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "async RPC write timed out")),
                }
            };
            for buf in batch.drain(..) {
                writer_pool.recycle(buf);
            }
            if let Err(e) = res {
                debug!("Async socket write error, closing connection: {:?}", e);
                break;
            }
        }
    });
    AsyncPipelineState {
        pool,
        sem,
        tx: reply_tx,
        handle,
    }
}

#[async_trait]
pub trait NFSTcp: Send + Sync {
    fn get_listen_port(&self) -> u16;
    fn get_listen_ip(&self) -> IpAddr;
    fn set_mount_listener(&mut self, signal: mpsc::Sender<bool>);
    async fn handle_forever(&self) -> io::Result<()>;
}

impl<T: NFSFileSystem + Send + Sync + 'static> NFSTcpListener<T> {
    pub async fn bind(ipstr: &str, fs: T) -> io::Result<NFSTcpListener<T>> {
        let arcfs: Arc<T> = Arc::new(fs);

        if let Some(port_str) = ipstr.strip_prefix("auto:") {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| io::Error::new(io::ErrorKind::AddrNotAvailable, "Port not in range 0..=65535"))?;
            let mut num_tries_left = 32;
            for try_ip in 1u16.. {
                let ip = generate_host_ip(try_ip);
                let result = NFSTcpListener::bind_addr(&format!("{ip}:{port}"), arcfs.clone()).await;
                match &result {
                    Err(_) if num_tries_left > 0 => num_tries_left -= 1,
                    _ => return result,
                }
            }
            unreachable!();
        }

        let (_, port_str) = ipstr
            .rsplit_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "IP Address must be of form ip:port"))?;
        let _port = port_str
            .parse::<u16>()
            .map_err(|_| io::Error::new(io::ErrorKind::AddrNotAvailable, "Port not in range 0..=65535"))?;

        NFSTcpListener::bind_addr(ipstr, arcfs).await
    }

    async fn bind_addr(ipstr: &str, arcfs: Arc<T>) -> io::Result<NFSTcpListener<T>> {
        let listener = TcpListener::bind(ipstr).await?;
        info!("Listening on {:?}", ipstr);

        let port = match listener.local_addr()? {
            SocketAddr::V4(s) => s.port(),
            SocketAddr::V6(s) => s.port(),
        };
        Ok(NFSTcpListener {
            listener,
            port,
            arcfs,
            mount_signal: None,
            export_name: Arc::from("/".to_string()),
            transaction_tracker: Arc::new(TransactionTracker::new(Duration::from_secs(60))),
            conn_semaphore: Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS)),
            ip_conns: Arc::new(StdMutex::new(HashMap::new())),
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            partial_read_timeout: DEFAULT_PARTIAL_READ_TIMEOUT,
            write_timeout: DEFAULT_WRITE_TIMEOUT,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        })
    }

    pub fn with_export_name<S: AsRef<str>>(&mut self, export_name: S) {
        let cleaned = export_name.as_ref().replace('\0', "");
        let parts: Vec<&str> = cleaned
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
            .collect();
        self.export_name = Arc::new(format!("/{}", parts.join("/")));
    }

    /// Limits maximum concurrent TCP connections (backpressure against connection-flood DoS).
    pub fn with_max_connections(&mut self, max_connections: usize) {
        self.conn_semaphore = Arc::new(Semaphore::new(max_connections.max(1)));
    }

    /// Limits maximum concurrent TCP connections from a single client IP (prevents single-IP pool starvation).
    pub fn with_max_connections_per_ip(&mut self, max_conns_per_ip: usize) {
        self.max_conns_per_ip = max_conns_per_ip.max(1);
    }

    /// Configures timeouts for stalled partial RPC frames (Slowloris) and blocked socket writes.
    pub fn with_io_timeouts(&mut self, partial_read_timeout: Duration, write_timeout: Duration) {
        self.partial_read_timeout = partial_read_timeout;
        self.write_timeout = write_timeout;
    }

    /// Configures timeout for completely idle TCP connections (blocks 0-byte connection exhaustion DoS).
    pub fn with_idle_timeout(&mut self, idle_timeout: Duration) {
        self.idle_timeout = idle_timeout;
    }
}

#[async_trait]
impl<T: NFSFileSystem + Send + Sync + 'static> NFSTcp for NFSTcpListener<T> {
    fn get_listen_port(&self) -> u16 {
        self.listener.local_addr().map(|a| a.port()).unwrap_or(self.port)
    }

    fn get_listen_ip(&self) -> IpAddr {
        self.listener
            .local_addr()
            .map(|a| a.ip())
            .unwrap_or_else(|_| IpAddr::from([127, 0, 0, 1]))
    }

    fn set_mount_listener(&mut self, signal: mpsc::Sender<bool>) {
        self.mount_signal = Some(signal);
    }

    async fn handle_forever(&self) -> io::Result<()> {
        loop {
            let Ok(permit) = self.conn_semaphore.clone().acquire_owned().await else {
                return Ok(());
            };
            let (socket, peer_addr) = match self.listener.accept().await {
                Ok(pair) => pair,
                Err(e) if is_transient_accept_err(&e) => {
                    drop(permit);
                    warn!("Transient TCP accept error (backing off): {:?}", e);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    continue;
                },
                Err(e) => return Err(e),
            };
            let Some(ip_guard) = IpConnGuard::try_acquire(&self.ip_conns, peer_addr.ip(), self.max_conns_per_ip) else {
                warn!("Per-IP connection limit ({}) exceeded for {}", self.max_conns_per_ip, peer_addr.ip());
                drop(socket);
                drop(permit);
                continue;
            };
            let client_addr = peer_addr.to_string();
            let conn = ConnectionContext::new(
                self.port,
                client_addr,
                self.arcfs.clone(),
                self.mount_signal.clone(),
                self.export_name.clone(),
                self.transaction_tracker.clone(),
            );
            let prt = self.partial_read_timeout;
            let wt = self.write_timeout;
            let it = self.idle_timeout;
            info!("Accepting connection from {}", conn.client_addr);
            tokio::spawn(async move {
                let _permit = permit;
                let _ip_guard = ip_guard;
                let _ = process_socket(socket, conn, prt, wt, it).await;
            });
        }
    }
}

#[inline]
fn is_transient_accept_err(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    ) || matches!(e.raw_os_error(), Some(23 | 24)) // ENFILE | EMFILE
}
