use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// Stats counts what the tarpit has wasted. All counters are atomic; the
// unique-IP set is capped so a spoofed-header flood cannot grow memory
// without limit.

const IP_SET_CAP: usize = 100_000;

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

    ips: Mutex<HashSet<IpAddr>>,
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
            ips: Mutex::new(HashSet::new()),
        })
    }

    /// Records an IP, but only real, parseable addresses, and only while
    /// the set is under its cap.
    pub fn saw_ip(&self, ip: &str) {
        let Ok(addr) = ip.parse::<IpAddr>() else {
            return;
        };
        let mut ips = self.ips.lock().unwrap();
        if ips.len() < IP_SET_CAP || ips.contains(&addr) {
            ips.insert(addr);
        }
    }

    pub fn unique_ips(&self) -> usize {
        self.ips.lock().unwrap().len()
    }

    pub fn json(&self) -> String {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        format!(
            "{{\"started_at_unix\":{},\"uptime_s\":{},\"mode\":\"{}\",\"listen\":\"{}\",\
             \"requests_total\":{},\"maze_pages\":{},\"streamed\":{},\"active_streams\":{},\
             \"bytes_sent\":{},\"unique_ips\":{}}}",
            self.started_unix,
            self.started.elapsed().as_secs(),
            self.mode,
            self.listen,
            load(&self.requests_total),
            load(&self.maze_pages),
            load(&self.streamed),
            self.active_streams.load(Ordering::Relaxed),
            load(&self.bytes_sent),
            self.unique_ips(),
        )
    }
}
