use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::transaction_tracker::{hash_client_addr, TransactionTracker};
use crate::vfs::NFSFileSystem;

/// Immutable per-connection state shared across all concurrent RPC tasks with zero `String` cloning.
pub struct ConnectionContext {
    pub local_port: u16,
    pub client_addr: String,
    pub client_key: u64,
    pub vfs: Arc<dyn NFSFileSystem + Send + Sync>,
    pub mount_signal: Option<mpsc::Sender<bool>>,
    pub export_name: Arc<String>,
    pub transaction_tracker: Arc<TransactionTracker>,
}

impl ConnectionContext {
    pub fn new(
        local_port: u16,
        client_addr: String,
        vfs: Arc<dyn NFSFileSystem + Send + Sync>,
        mount_signal: Option<mpsc::Sender<bool>>,
        export_name: Arc<String>,
        transaction_tracker: Arc<TransactionTracker>,
    ) -> Arc<Self> {
        let client_key = hash_client_addr(&client_addr);
        Arc::new(Self {
            local_port,
            client_addr,
            client_key,
            vfs,
            mount_signal,
            export_name,
            transaction_tracker,
        })
    }
}

/// Zero-allocation per-RPC context borrowing `ConnectionContext` directly (no `Arc::clone`).
#[derive(Copy, Clone)]
pub struct RPCContext<'a> {
    pub conn: &'a ConnectionContext,
    pub auth_uid: u32,
    pub auth_gid: u32,
}

impl<'a> RPCContext<'a> {
    #[inline]
    pub fn from_conn(conn: &'a ConnectionContext) -> Self {
        Self {
            conn,
            auth_uid: 0,
            auth_gid: 0,
        }
    }
}

impl Deref for RPCContext<'_> {
    type Target = ConnectionContext;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.conn
    }
}

impl fmt::Debug for RPCContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RPCContext")
            .field("local_port", &self.conn.local_port)
            .field("client_addr", &self.conn.client_addr)
            .field("auth_uid", &self.auth_uid)
            .field("auth_gid", &self.auth_gid)
            .finish()
    }
}
