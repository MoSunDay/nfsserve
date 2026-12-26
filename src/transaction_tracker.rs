use std::collections::hash_map::{self, RandomState};
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const NUM_SHARDS: usize = 64;
const SHARD_MASK: usize = NUM_SHARDS - 1;
const DEFAULT_MAX_ENTRIES_PER_SHARD: usize = 4096;
const MAX_CACHED_REPLY_BYTES: usize = 4096;
const MAX_CACHED_BYTES_PER_SHARD: usize = 1024 * 1024; // 1 MiB/shard -> <= 64 MiB global ceiling
const EVICT_BATCH: usize = 4;

static DRC_HASH_SEED: OnceLock<u64> = OnceLock::new();

#[inline]
fn drc_hash_seed() -> u64 {
    *DRC_HASH_SEED.get_or_init(|| {
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 8];
            if std::io::Read::read_exact(&mut f, &mut buf).is_ok() {
                let v = u64::from_le_bytes(buf);
                if v != 0 {
                    return v;
                }
            }
        }
        let mut h = RandomState::new().build_hasher();
        h.write_u32(std::process::id());
        h.finish().max(1)
    })
}

/// Fast per-process seeded 64-bit hash for client address keys (blocks shard-targeting DoS).
#[inline]
pub fn hash_client_addr(addr: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ drc_hash_seed();
    for b in addr.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransactionDecision {
    /// Proceed to execute the RPC; caller holds the RAII guard.
    Execute,
    /// Duplicate request currently in flight; drop silently.
    DropInProgress,
    /// Duplicate of a completed non-idempotent request with cached wire reply (without 4B RM header).
    Replay(Vec<u8>),
    /// Duplicate of a completed request whose reply was too large to cache.
    DropCompleted,
}

enum EntryState {
    InProgress { started: Instant, attempt_id: u64 },
    Completed { completed: Instant, reply: Option<Vec<u8>> },
}

impl EntryState {
    #[inline]
    fn reply_bytes(&self) -> usize {
        match self {
            EntryState::Completed { reply: Some(v), .. } => v.len(),
            _ => 0,
        }
    }
}

struct Shard {
    map: HashMap<(u64, u32), EntryState>,
    order: VecDeque<(Instant, (u64, u32))>,
    cached_bytes: usize,
    next_attempt: u64,
}

impl Shard {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cached_bytes: 0,
            next_attempt: 1,
        }
    }

    #[inline]
    fn alloc_attempt(&mut self) -> u64 {
        let id = self.next_attempt;
        self.next_attempt = self.next_attempt.wrapping_add(1).max(1);
        id
    }

    #[inline]
    fn remove_key(&mut self, key: &(u64, u32)) {
        if let Some(old) = self.map.remove(key) {
            self.cached_bytes = self.cached_bytes.saturating_sub(old.reply_bytes());
        }
    }

    /// Amortized O(1) expiry eviction plus hard-cap enforcement for entries, cached bytes, and ghost queue entries.
    #[inline]
    fn evict(&mut self, now: Instant, retention: Duration, max_entries: usize) {
        let mut budget = EVICT_BATCH;
        let max_order = max_entries.saturating_mul(2);
        let mut live_skips = 0usize;

        while let Some(&(ts, key)) = self.order.front() {
            let expired = now.saturating_duration_since(ts) >= retention;
            let over_entries = self.map.len() >= max_entries;
            let over_bytes = self.cached_bytes > MAX_CACHED_BYTES_PER_SHARD;
            let over_order = self.order.len() > max_order;
            let hard_pressure = over_entries || over_bytes || over_order;

            if !hard_pressure && (!expired || budget == 0) {
                break;
            }
            if !hard_pressure {
                budget -= 1;
            }

            self.order.pop_front();
            match self.map.get(&key) {
                None => {}, // Ghost entry from abort_in_progress: discard immediately
                Some(EntryState::Completed { completed, .. }) => {
                    if over_entries || over_bytes || now.saturating_duration_since(*completed) >= retention {
                        self.remove_key(&key);
                    }
                },
                Some(EntryState::InProgress { started, .. }) => {
                    if now.saturating_duration_since(*started) >= retention.saturating_mul(2) {
                        self.remove_key(&key);
                    } else if hard_pressure {
                        // Re-queue live in-flight entry once and bound loop iterations
                        self.order.push_back((ts, key));
                        live_skips += 1;
                        if live_skips >= self.order.len() {
                            break;
                        }
                    }
                },
            }
        }
    }
}

/// 64-way sharded, O(1) amortized Duplicate Request Cache (DRC) with monotonic `Instant`
/// timestamps, hard memory/entry bounds, ghost-entry cleanup, and RAII abort cleanup.
pub struct TransactionTracker {
    retention_period: Duration,
    max_entries_per_shard: usize,
    shards: [Mutex<Shard>; NUM_SHARDS],
}

impl TransactionTracker {
    pub fn new(retention_period: Duration) -> Self {
        Self::with_capacity(retention_period, DEFAULT_MAX_ENTRIES_PER_SHARD)
    }

    pub fn with_capacity(retention_period: Duration, max_entries_per_shard: usize) -> Self {
        Self {
            retention_period,
            max_entries_per_shard: max_entries_per_shard.max(16),
            shards: std::array::from_fn(|_| Mutex::new(Shard::new())),
        }
    }

    #[inline]
    fn shard_idx(client_key: u64, xid: u32) -> usize {
        let mixed = (xid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ client_key ^ drc_hash_seed();
        ((mixed ^ (mixed >> 16) ^ (mixed >> 32)) as usize) & SHARD_MASK
    }

    /// Begin tracking a non-idempotent RPC transaction.
    pub fn begin(self: &Arc<Self>, client_key: u64, xid: u32) -> (TransactionDecision, Option<TransactionGuard>) {
        let idx = Self::shard_idx(client_key, xid);
        let now = Instant::now();
        let key = (client_key, xid);
        let mut guard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        let shard = &mut *guard;
        shard.evict(now, self.retention_period, self.max_entries_per_shard);

        let attempt_id = shard.alloc_attempt();
        let hard_cap = self.max_entries_per_shard.saturating_mul(2);
        if !shard.map.contains_key(&key) && shard.map.len() >= hard_cap {
            return (TransactionDecision::Execute, None);
        }

        match shard.map.entry(key) {
            hash_map::Entry::Vacant(e) => {
                e.insert(EntryState::InProgress { started: now, attempt_id });
                shard.order.push_back((now, key));
                let guard = TransactionGuard {
                    tracker: Arc::clone(self),
                    shard_idx: idx,
                    key,
                    attempt_id,
                    completed: false,
                };
                (TransactionDecision::Execute, Some(guard))
            },
            hash_map::Entry::Occupied(mut e) => match e.get() {
                EntryState::InProgress { started, .. } => {
                    if now.saturating_duration_since(*started) >= self.retention_period {
                        e.insert(EntryState::InProgress { started: now, attempt_id });
                        shard.order.push_back((now, key));
                        let guard = TransactionGuard {
                            tracker: Arc::clone(self),
                            shard_idx: idx,
                            key,
                            attempt_id,
                            completed: false,
                        };
                        (TransactionDecision::Execute, Some(guard))
                    } else {
                        (TransactionDecision::DropInProgress, None)
                    }
                },
                EntryState::Completed { completed, reply } => {
                    if now.saturating_duration_since(*completed) >= self.retention_period {
                        let old_bytes = e.get().reply_bytes();
                        e.insert(EntryState::InProgress { started: now, attempt_id });
                        shard.cached_bytes = shard.cached_bytes.saturating_sub(old_bytes);
                        shard.order.push_back((now, key));
                        let guard = TransactionGuard {
                            tracker: Arc::clone(self),
                            shard_idx: idx,
                            key,
                            attempt_id,
                            completed: false,
                        };
                        (TransactionDecision::Execute, Some(guard))
                    } else if let Some(cached) = reply {
                        (TransactionDecision::Replay(cached.clone()), None)
                    } else {
                        (TransactionDecision::DropCompleted, None)
                    }
                },
            },
        }
    }

    fn finish_completed(&self, shard_idx: usize, key: (u64, u32), attempt_id: u64, reply: Option<Vec<u8>>) {
        let cached = reply.filter(|b| b.len() <= MAX_CACHED_REPLY_BYTES);
        let now = Instant::now();
        let mut guard = self.shards[shard_idx].lock().unwrap_or_else(|e| e.into_inner());
        let shard = &mut *guard;
        let add_bytes = cached.as_ref().map(|v| v.len()).unwrap_or(0);
        if let Some(entry) = shard.map.get_mut(&key) {
            if !matches!(*entry, EntryState::InProgress { attempt_id: cur, .. } if cur == attempt_id) {
                return;
            }
            let old_bytes = entry.reply_bytes();
            let next_bytes = shard.cached_bytes.saturating_sub(old_bytes).saturating_add(add_bytes);
            if next_bytes <= MAX_CACHED_BYTES_PER_SHARD {
                shard.cached_bytes = next_bytes;
                *entry = EntryState::Completed {
                    completed: now,
                    reply: cached,
                };
            } else {
                shard.cached_bytes = shard.cached_bytes.saturating_sub(old_bytes);
                *entry = EntryState::Completed {
                    completed: now,
                    reply: None,
                };
            }
        }
        shard.evict(now, self.retention_period, self.max_entries_per_shard);
    }

    fn abort_in_progress(&self, shard_idx: usize, key: (u64, u32), attempt_id: u64) {
        let mut shard = self.shards[shard_idx].lock().unwrap_or_else(|e| e.into_inner());
        if matches!(shard.map.get(&key), Some(EntryState::InProgress { attempt_id: cur, .. }) if *cur == attempt_id) {
            shard.remove_key(&key);
        }
    }
}

/// RAII guard that removes an `InProgress` transaction if dropped without calling `complete()`.
pub struct TransactionGuard {
    tracker: Arc<TransactionTracker>,
    shard_idx: usize,
    key: (u64, u32),
    attempt_id: u64,
    completed: bool,
}

impl TransactionGuard {
    pub fn complete(mut self, reply: Option<Vec<u8>>) {
        self.completed = true;
        self.tracker.finish_completed(self.shard_idx, self.key, self.attempt_id, reply);
    }
}

impl Drop for TransactionGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.tracker.abort_in_progress(self.shard_idx, self.key, self.attempt_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drc_replay_inprogress_and_raii_abort() {
        let tracker = Arc::new(TransactionTracker::new(Duration::from_secs(60)));
        let ck = hash_client_addr("127.0.0.1:45678");

        let (dec, guard) = tracker.begin(ck, 42);
        assert_eq!(dec, TransactionDecision::Execute);
        let (dec2, g2) = tracker.begin(ck, 42);
        assert_eq!(dec2, TransactionDecision::DropInProgress);
        assert!(g2.is_none());

        guard.unwrap().complete(Some(vec![1, 2, 3, 4]));
        let (dec3, g3) = tracker.begin(ck, 42);
        assert_eq!(dec3, TransactionDecision::Replay(vec![1, 2, 3, 4]));
        assert!(g3.is_none());

        let (dec4, guard4) = tracker.begin(ck, 99);
        assert_eq!(dec4, TransactionDecision::Execute);
        drop(guard4);
        let (dec5, guard5) = tracker.begin(ck, 99);
        assert_eq!(dec5, TransactionDecision::Execute);
        guard5.unwrap().complete(Some(vec![9]));
    }

    #[test]
    fn test_drc_ghost_queue_and_byte_budget_bounded() {
        let tracker = Arc::new(TransactionTracker::with_capacity(Duration::from_secs(60), 32));
        let ck = hash_client_addr("127.0.0.1:51000");

        // Flood 5,000 aborted requests -> ghost entries in `order` MUST stay bounded <= 2*32 + 1
        for xid in 0..5_000u32 {
            let (dec, guard) = tracker.begin(ck, xid);
            assert_eq!(dec, TransactionDecision::Execute);
            drop(guard);
        }
        for s in &tracker.shards {
            let sh = s.lock().unwrap();
            assert!(sh.order.len() <= 65, "ghost order queue leaked: {}", sh.order.len());
            assert!(sh.map.is_empty());
        }

        // Flood 4,000 completed 4 KiB replies -> map <= 32 and cached_bytes <= MAX_CACHED_BYTES_PER_SHARD
        for xid in 10_000..14_000u32 {
            let (_, guard) = tracker.begin(ck, xid);
            guard.unwrap().complete(Some(vec![0xABu8; 4096]));
        }
        for s in &tracker.shards {
            let sh = s.lock().unwrap();
            assert!(sh.map.len() <= 32, "shard map exceeded hard cap: {}", sh.map.len());
            assert!(sh.cached_bytes <= MAX_CACHED_BYTES_PER_SHARD);
        }
    }

    #[test]
    fn test_drc_o1_throughput_100k_ops() {
        let tracker = Arc::new(TransactionTracker::new(Duration::from_secs(60)));
        let ck = hash_client_addr("127.0.0.1:50000");
        let t0 = Instant::now();
        for xid in 0..100_000u32 {
            let (dec, guard) = tracker.begin(ck, xid);
            assert_eq!(dec, TransactionDecision::Execute);
            guard.unwrap().complete(Some(vec![0u8; 32]));
        }
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn test_drc_expired_guard_does_not_abort_retry_and_hard_cap() {
        let tracker = Arc::new(TransactionTracker::with_capacity(Duration::from_millis(20), 16));
        let ck = hash_client_addr("127.0.0.1:52000");

        let (d1, g1) = tracker.begin(ck, 777);
        assert_eq!(d1, TransactionDecision::Execute);
        std::thread::sleep(Duration::from_millis(30));

        // Retry takes over after retention expiry -> gets attempt_id 2
        let (d2, g2) = tracker.begin(ck, 777);
        assert_eq!(d2, TransactionDecision::Execute);

        // Old guard drops -> MUST NOT delete retry's in-progress entry!
        drop(g1);
        let (d3, _) = tracker.begin(ck, 777);
        assert_eq!(d3, TransactionDecision::DropInProgress);

        // Retry completes -> replay works cleanly
        g2.unwrap().complete(Some(vec![4, 2]));
        let (d4, _) = tracker.begin(ck, 777);
        assert_eq!(d4, TransactionDecision::Replay(vec![4, 2]));

        // Saturated InProgress entries cannot grow any shard map beyond 2 * max_entries_per_shard
        let mut live_guards = Vec::new();
        for xid in 1000..5000u32 {
            let (d, g) = tracker.begin(ck, xid);
            assert_eq!(d, TransactionDecision::Execute);
            if let Some(guard) = g {
                live_guards.push(guard);
            }
        }
        for s in &tracker.shards {
            let sh = s.lock().unwrap();
            assert!(sh.map.len() <= 32, "saturated shard exceeded hard cap: {}", sh.map.len());
        }
        drop(live_guards);
    }
}
