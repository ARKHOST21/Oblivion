use std::collections::HashSet;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// Stats counts what the tarpit has wasted. All counters are atomic; the
// unique-IP set is small and guarded by a mutex.

pub struct Stats {
    pub started_unix: u64,
    pub started: Instant,
    pub mode: String,
    pub listen: String,

    pub requests_total: AtomicU64, // requests that received maze content
    pub maze_pages: AtomicU64,     // finite HTML pages served
    pub streamed: AtomicU64,       // endless streamed responses served
    pub active_streams: Arc<AtomicI64>, // streams open right now
    pub bytes_sent: AtomicU64,     // bytes fed into the void
    pub traps_tripped: AtomicU64,  // unique client IPs seen for the first time

    ips: Mutex<HashSet<String>>,
}

impl Stats {
    pub fn new(mode: &str, listen: &str) -> Arc<Self> {
        let started_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Arc::new(Self {
            started_unix,
            started: Instant::now(),
            mode: mode.to_string(),
            listen: listen.to_string(),
            requests_total: AtomicU64::new(0),
            maze_pages: AtomicU64::new(0),
            streamed: AtomicU64::new(0),
            active_streams: Arc::new(AtomicI64::new(0)),
            bytes_sent: AtomicU64::new(0),
            traps_tripped: AtomicU64::new(0),
            ips: Mutex::new(HashSet::new()),
        })
    }

    /// Records an IP; returns true the first time it is seen.
    pub fn saw_ip(&self, ip: &str) -> bool {
        self.ips.lock().unwrap().insert(ip.to_string())
    }

    pub fn unique_ips(&self) -> usize {
        self.ips.lock().unwrap().len()
    }

    pub fn json(&self) -> String {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        format!(
            "{{\"started_at_unix\":{},\"uptime_s\":{},\"mode\":\"{}\",\"listen\":\"{}\",\
             \"requests_total\":{},\"maze_pages\":{},\"streamed\":{},\"active_streams\":{},\
             \"bytes_sent\":{},\"traps_tripped\":{},\"unique_ips\":{}}}",
            self.started_unix,
            self.started.elapsed().as_secs(),
            self.mode,
            self.listen,
            load(&self.requests_total),
            load(&self.maze_pages),
            load(&self.streamed),
            self.active_streams.load(Ordering::Relaxed),
            load(&self.bytes_sent),
            load(&self.traps_tripped),
            self.unique_ips(),
        )
    }
}
