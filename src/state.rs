use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

pub const NUM_SHARDS: usize = 16;
pub const MAX_IDENTITIES: usize = 100_000;
const PER_SHARD_CAP: usize = MAX_IDENTITIES / NUM_SHARDS;

#[derive(Debug, Clone)]
pub struct ScoreEvent {
    pub rule_id: &'static str,
    pub points: u32,
    pub at: Instant,
}

#[derive(Debug)]
pub struct IdentityRecord {
    pub score_events: Vec<ScoreEvent>,
    pub trapped_until: Option<Instant>,
    pub blocked_until: Option<Instant>,
    pub request_timestamps: VecDeque<Instant>,
    pub sensitive_paths: HashMap<String, Instant>,
    pub login_post_timestamps: VecDeque<Instant>,
    pub total_requests: u64,
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub issued_canary: Option<String>,
    pub rule_last_awarded: HashMap<&'static str, Instant>,
}

impl IdentityRecord {
    pub fn new(now: Instant) -> Self {
        Self {
            score_events: Vec::new(),
            trapped_until: None,
            blocked_until: None,
            request_timestamps: VecDeque::new(),
            sensitive_paths: HashMap::new(),
            login_post_timestamps: VecDeque::new(),
            total_requests: 0,
            first_seen: now,
            last_seen: now,
            issued_canary: None,
            rule_last_awarded: HashMap::new(),
        }
    }

    pub fn prune(&mut self, now: Instant, window: Duration) {
        self.score_events
            .retain(|ev| now.saturating_duration_since(ev.at) <= window);

        let one_min = Duration::from_secs(60);
        while let Some(&front) = self.request_timestamps.front() {
            if now.saturating_duration_since(front) > one_min {
                self.request_timestamps.pop_front();
            } else {
                break;
            }
        }
        while let Some(&front) = self.login_post_timestamps.front() {
            if now.saturating_duration_since(front) > one_min {
                self.login_post_timestamps.pop_front();
            } else {
                break;
            }
        }
        self.sensitive_paths
            .retain(|_, ts| now.saturating_duration_since(*ts) <= one_min);

        if let Some(until) = self.trapped_until {
            if now >= until {
                // TTL expired: reset trap and score so false positives recover cleanly.
                self.trapped_until = None;
                self.score_events.clear();
            }
        }
        if let Some(until) = self.blocked_until {
            if now >= until {
                self.blocked_until = None;
            }
        }
    }

    /// True (and records the award) if `rule_id` was not awarded within
    /// `cooldown`. Prevents threshold rules from re-awarding every request.
    pub fn award_with_cooldown(
        &mut self,
        rule_id: &'static str,
        now: Instant,
        cooldown: Duration,
    ) -> bool {
        if let Some(&last) = self.rule_last_awarded.get(rule_id) {
            if now.saturating_duration_since(last) < cooldown {
                return false;
            }
        }
        self.rule_last_awarded.insert(rule_id, now);
        true
    }

    pub fn current_score(&self) -> u32 {
        self.score_events
            .iter()
            .fold(0u32, |acc, ev| acc.saturating_add(ev.points))
    }

    pub fn is_trapped(&self, now: Instant) -> bool {
        self.trapped_until.map(|u| now < u).unwrap_or(false)
    }

    pub fn is_blocked(&self, now: Instant) -> bool {
        self.blocked_until.map(|u| now < u).unwrap_or(false)
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub total_requests: AtomicU64,
    pub forwarded: AtomicU64,
    pub tarpitted: AtomicU64,
    pub trapped: AtomicU64,
    pub blocked: AtomicU64,
    pub decoy_interactions: AtomicU64,
    pub canaries_issued: AtomicU64,
    pub canaries_used: AtomicU64,
    pub upstream_errors: AtomicU64,
}

#[derive(Debug, Serialize)]
pub struct MetricsSnapshot {
    pub total_requests: u64,
    pub forwarded: u64,
    pub tarpitted: u64,
    pub trapped: u64,
    pub blocked: u64,
    pub decoy_interactions: u64,
    pub canaries_issued: u64,
    pub canaries_used: u64,
    pub upstream_errors: u64,
    pub active_identities: usize,
}

impl Metrics {
    pub fn snapshot(&self, active_identities: usize) -> MetricsSnapshot {
        MetricsSnapshot {
            total_requests: self.total_requests.load(Ordering::Relaxed),
            forwarded: self.forwarded.load(Ordering::Relaxed),
            tarpitted: self.tarpitted.load(Ordering::Relaxed),
            trapped: self.trapped.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            decoy_interactions: self.decoy_interactions.load(Ordering::Relaxed),
            canaries_issued: self.canaries_issued.load(Ordering::Relaxed),
            canaries_used: self.canaries_used.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            active_identities,
        }
    }
}

pub struct StateStore {
    shards: Vec<RwLock<HashMap<String, IdentityRecord>>>,
    pub metrics: Metrics,
}

impl StateStore {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(NUM_SHARDS);
        for _ in 0..NUM_SHARDS {
            shards.push(RwLock::new(HashMap::new()));
        }
        Self {
            shards,
            metrics: Metrics::default(),
        }
    }

    fn shard_index(key: &str) -> usize {
        let mut h: usize = 5381;
        for b in key.as_bytes() {
            h = h.wrapping_mul(33).wrapping_add(*b as usize);
        }
        h % NUM_SHARDS
    }

    pub fn with_identity_mut<F, R>(&self, key: &str, now: Instant, f: F) -> R
    where
        F: FnOnce(&mut IdentityRecord) -> R,
    {
        let idx = Self::shard_index(key);
        let mut guard = match self.shards[idx].write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if !guard.contains_key(key) && guard.len() >= PER_SHARD_CAP {
            // Evict least recently seen entry in this shard
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, rec)| rec.last_seen)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }

        let rec = guard
            .entry(key.to_string())
            .or_insert_with(|| IdentityRecord::new(now));
        rec.last_seen = now;
        f(rec)
    }

    pub fn active_identities(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| match shard.read() {
                Ok(g) => g.len(),
                Err(poisoned) => poisoned.into_inner().len(),
            })
            .sum()
    }

    pub fn cleanup_expired(&self, now: Instant, window: Duration) {
        for shard in &self.shards {
            let mut guard = match shard.write() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.retain(|_, rec| {
                rec.prune(now, window);
                let idle = now.saturating_duration_since(rec.last_seen);
                rec.is_trapped(now) || rec.is_blocked(now) || idle <= window
            });
        }
    }
}

impl Default for StateStore {
    fn default() -> Self {
        Self::new()
    }
}

pub fn spawn_cleanup_task(store: Arc<StateStore>, window: Duration) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            store.cleanup_expired(Instant::now(), window);
        }
    });
}
