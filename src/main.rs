mod maze;
mod proxy;
mod stats;
mod trap;
mod util;
mod words;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt as _;
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::sync::Semaphore;

use crate::maze::Maze;
use crate::proxy::{ConnPermit, OriginProxy};
use crate::stats::Stats;
use crate::trap::Trap;
use crate::util::{full, tok, BoxError, RespBody};

type Resp = Response<RespBody>;

// Connections over --max-conns that may be open at once, only to be told so:
// they get a 503 (or an answer from a service route) and are closed. Beyond
// this many, a new connection is closed without a word.
const OVERFLOW_CONNS: usize = 256;
// How long a connection over the cap may take to send its request.
const OVERFLOW_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

const USAGE: &str = "\
oblivion - a web tarpit that feeds AI agents and bots into an endless maze

USAGE: oblivion [FLAGS]

  --listen <addr>        listen address (default 127.0.0.1:8991)
  --mode <sidecar|proxy> sidecar: front server routes to oblivion (default)
                         proxy: oblivion fronts the origin directly
  --origin <url>         origin to protect in proxy mode (http://127.0.0.1:8080,
                         plain HTTP only; terminate TLS upstream)
  --secret-file <path>   HMAC secret file (default: XDG state dir)
  --trap-cookie <name>   cookie marking trapped clients (obv_trap)
  --pardon-cookie <name> signed pardon cookie for humans (obv_pardon)
  --no-stream[=false]    finite maze pages instead of endless streams
  --stream-cap <dur>     max duration of one streamed response (90s)
  --drip-min <dur>       min pause between streamed paragraphs (80ms)
  --drip-max <dur>       max pause between streamed paragraphs (400ms)
  --links-min <n>        min maze links per page (8)
  --links-max <n>        max maze links per page (24)
  --paras-min <n>        min paragraphs per maze page (4)
  --paras-max <n>        max paragraphs per maze page (10)
  --max-conns <n>        cap on concurrent client connections (4096); over
                         it, visitors get a 503 at once instead of waiting
  --ip-ttl <dur>         how long proxy-mode IP memory holds an IP (30m)
  --trap-ua <list>       comma-separated UA substrings trapped on sight (bytespider)
  --real-ip-header <h>   read the client IP from this header, taking its
                         RIGHTMOST value (e.g. X-Forwarded-For); the front
                         server must overwrite it with the real client IP
  --stats-token <tok>    token for /stats, sent as the X-Obv-Token header.
                         Direct loopback access needs no token; behind a
                         front server (with --real-ip-header) it always does
  --help                 show this help
";

#[derive(Clone)]
pub struct Config {
    listen: String,
    mode: String,
    origin: String,
    secret_file: Option<String>,
    trap_cookie: String,
    pardon_cookie: String,
    stream: bool,
    stream_cap: Duration,
    drip_min: Duration,
    drip_max: Duration,
    links_min: usize,
    links_max: usize,
    paras_min: usize,
    paras_max: usize,
    max_conns: usize,
    ip_ttl: Duration,
    trap_ua: Vec<String>,
    real_ip_header: Option<String>,
    stats_token: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8991".into(),
            mode: "sidecar".into(),
            origin: "http://127.0.0.1:8080".into(),
            secret_file: None,
            trap_cookie: "obv_trap".into(),
            pardon_cookie: "obv_pardon".into(),
            stream: true,
            stream_cap: Duration::from_secs(90),
            drip_min: Duration::from_millis(80),
            drip_max: Duration::from_millis(400),
            links_min: 8,
            links_max: 24,
            paras_min: 4,
            paras_max: 10,
            max_conns: 4096,
            ip_ttl: Duration::from_secs(30 * 60),
            trap_ua: vec!["bytespider".into()],
            real_ip_header: None,
            stats_token: None,
        }
    }
}

pub struct App {
    pub cfg: Config,
    pub stats: Arc<Stats>,
    pub trap: Trap,
    pub maze: Maze,
    pub proxy: Option<OriginProxy>,
}

#[tokio::main]
async fn main() {
    let cfg = match parse_flags() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("oblivion: {e}\ntry --help");
            std::process::exit(2);
        }
    };

    for (label, name) in [("--trap-cookie", &cfg.trap_cookie), ("--pardon-cookie", &cfg.pardon_cookie)] {
        if !valid_cookie_name(name) {
            eprintln!("oblivion: {label} {name:?} is not a valid RFC 6265 cookie name");
            std::process::exit(2);
        }
    }

    // Build the proxy before touching the secret file: config errors
    // should not have side effects.
    let conns = Arc::new(Semaphore::new(cfg.max_conns));
    let proxy = match cfg.mode.as_str() {
        "proxy" => match OriginProxy::new(&cfg.origin, conns.clone()) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!("oblivion: {e}");
                std::process::exit(2);
            }
        },
        _ => None,
    };

    let secret = match load_secret(cfg.secret_file.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("oblivion: {e}");
            std::process::exit(1);
        }
    };

    let stats = Stats::new(&cfg.mode, &cfg.listen);
    let trap = Trap::new(
        secret,
        cfg.trap_cookie.clone(),
        cfg.pardon_cookie.clone(),
        cfg.trap_ua.clone(),
        cfg.real_ip_header.clone(),
        cfg.ip_ttl,
        cfg.mode == "sidecar",
        stats.clone(),
    );
    let maze = Maze {
        stream: cfg.stream,
        stream_cap: cfg.stream_cap,
        drip_min: cfg.drip_min,
        drip_max: cfg.drip_max,
        links_min: cfg.links_min,
        links_max: cfg.links_max,
        paras_min: cfg.paras_min,
        paras_max: cfg.paras_max,
    };
    let listen = cfg.listen.clone();
    let app = Arc::new(App {
        cfg,
        stats,
        trap,
        maze,
        proxy,
    });

    let listener = match tokio::net::TcpListener::bind(&listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("oblivion: cannot bind {listen}: {e}");
            std::process::exit(1);
        }
    };
    eprintln!(
        "oblivion: mode={} listen={} stream={} max_conns={}",
        app.cfg.mode, listen, app.maze.stream, app.cfg.max_conns
    );
    if app.cfg.mode == "proxy" {
        eprintln!("oblivion: proxying to {}", app.cfg.origin);
    }

    // The tarpit wants many slow connections, but not unbounded ones: one
    // permit per live connection, released when the connection ends. Over the
    // cap a connection is refused, never left waiting: a front server would
    // hold its own two connections for each one that waits here, and pardon
    // checks would hang with them.
    let overflow = Arc::new(Semaphore::new(OVERFLOW_CONNS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let (permit, full_up) = match conns.clone().try_acquire_owned() {
                    Ok(p) => (p, false),
                    Err(_) => match overflow.clone().try_acquire_owned() {
                        Ok(p) => (p, true),
                        Err(_) => continue, // dropping the stream closes it
                    },
                };
                let app = app.clone();
                let permit_slot = Arc::new(std::sync::Mutex::new(Some(permit)));
                tokio::spawn(async move {
                    let svc = service_fn(move |mut req: Request<Incoming>| {
                        let app = app.clone();
                        let permit_slot = permit_slot.clone();
                        async move {
                            if full_up && !is_service_route(req.uri().path()) {
                                return Ok(busy());
                            }
                            req.extensions_mut().insert(ConnPermit(permit_slot));
                            route(app, req, peer).await
                        }
                    });
                    let result = hyper::server::conn::http1::Builder::new()
                        .timer(TokioTimer::new())
                        .keep_alive(!full_up)
                        .header_read_timeout(if full_up {
                            OVERFLOW_HEADER_TIMEOUT
                        } else {
                            Duration::from_secs(30)
                        })
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades()
                        .await;
                    if let Err(e) = result {
                        // Client disconnects are the normal way a trapped
                        // bot leaves; only real faults are worth logging.
                        let quiet = e.is_incomplete_message()
                            || e.is_canceled()
                            || e.is_body_write_aborted()
                            || e.is_closed()
                            || quiet_connection_error(&e);
                        if !quiet {
                            let mut msg = format!("oblivion: connection error: {e}");
                            let mut source = std::error::Error::source(&e);
                            while let Some(err) = source {
                                msg.push_str(": ");
                                msg.push_str(&err.to_string());
                                source = err.source();
                            }
                            eprintln!("{msg}");
                        }
                    }
                });
            }
            Err(e) => {
                // e.g. EMFILE: without a pause this spins at 100% CPU.
                eprintln!("oblivion: accept error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn route(app: Arc<App>, req: Request<Incoming>, peer: SocketAddr) -> Result<Resp, Infallible> {
    Ok(handle(app, req, peer).await)
}

fn is_prefetch(req: &Request<Incoming>) -> bool {
    ["sec-purpose", "purpose", "x-moz"].iter().any(|name| {
        req.headers().get_all(*name).iter().any(|value| {
            value
                .to_str()
                .ok()
                .is_some_and(|s| s.to_ascii_lowercase().contains("prefetch"))
        })
    })
}

// Client resets and header timeouts are normal ways connections end; only
// real faults are worth logging.
fn quiet_connection_error(e: &hyper::Error) -> bool {
    if e.is_timeout() {
        return true;
    }
    let mut source = std::error::Error::source(e);
    while let Some(err) = source {
        if let Some(hyper_err) = err.downcast_ref::<hyper::Error>() {
            if hyper_err.is_timeout() {
                return true;
            }
        }
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            use std::io::ErrorKind;
            if matches!(
                io_err.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::NotConnected
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::TimedOut
            ) {
                return true;
            }
        }
        source = err.source();
    }
    false
}

// Short answers that must work when the tarpit is full: a front server
// checks pardons on /check for people who are not bots.
fn is_service_route(path: &str) -> bool {
    matches!(
        path,
        "/health" | "/stats" | "/check" | "/t/escape" | "/oblivion.js"
    )
}

// The answer over --max-conns. No trap cookie: nobody was served the maze.
fn busy() -> Resp {
    let mut resp = text(503, "busy\n");
    let h = resp.headers_mut();
    h.insert(RETRY_AFTER, HeaderValue::from_static("60"));
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn handle(app: Arc<App>, req: Request<Incoming>, peer: SocketAddr) -> Resp {
    let path = req.uri().path();
    match path {
        "/health" => return text(200, "ok\n"),
        "/stats" => return stats_route(&app, &req, peer),
        "/oblivion.js" => return js_bait(),
        "/t/escape" => return escape_route(&app),
        "/check" => return check_route(&app, req),
        p if p.starts_with("/t/") => return maze_route(app, &req, peer).await,
        _ => {}
    }
    match &app.proxy {
        Some(op) => {
            if app.trap.is_trapped(&req, peer) {
                maze_route(app, &req, peer).await
            } else {
                op.forward(req, peer, app.stats.clone()).await
            }
        }
        // Sidecar: the front server only forwards lost clients here, so
        // any path at all belongs to the maze - not just /t/*.
        None => maze_route(app, &req, peer).await,
    }
}

async fn maze_route(app: Arc<App>, req: &Request<Incoming>, peer: SocketAddr) -> Resp {
    app.stats.requests_total.fetch_add(1, Ordering::Relaxed);
    let ip = app.trap.client_ip(req, peer);

    let mut builder = Response::builder().status(200);
    {
        let hm = builder.headers_mut().unwrap();
        Maze::headers(hm);
        if !is_prefetch(req) {
            app.trap.mark(hm, &ip);
        }
    }

    let body: RespBody = if app.maze.stream {
        app.stats.streamed.fetch_add(1, Ordering::Relaxed);
        app.stats.active_streams.fetch_add(1, Ordering::Relaxed);
        let head = app.maze.stream_head();
        app.stats
            .bytes_sent
            .fetch_add(head.len() as u64, Ordering::Relaxed);
        let drip = app.maze.drip_stream(app.stats.clone());
        let body_stream = futures_util::StreamExt::chain(
            futures_util::stream::iter(vec![Ok::<_, BoxError>(hyper::body::Frame::data(
                Bytes::from(head),
            ))]),
            drip,
        );
        let gauged = maze::GaugeStream {
            inner: Box::pin(body_stream),
            gauge: app.stats.active_streams.clone(),
        };
        http_body_util::StreamBody::new(gauged).boxed()
    } else {
        let html = app.maze.page_html();
        app.stats.maze_pages.fetch_add(1, Ordering::Relaxed);
        app.stats
            .bytes_sent
            .fetch_add(html.len() as u64, Ordering::Relaxed);
        full(html)
    };
    builder.body(body).unwrap()
}

fn escape_route(app: &App) -> Resp {    let mut builder = Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8");
    app.trap.pardon(builder.headers_mut().unwrap());
    builder
        .body(full(
            "<!doctype html><meta charset=\"utf-8\"><title>Pardoned</title>\
             <p>You have been pardoned and may <a href=\"/\">return</a>.</p>",
        ))
        .unwrap()
}

// /check lets a front server verify a pardon signature at the edge:
// nginx auth_request and Caddy forward_auth send the client's cookies
// here; 204 means "valid signed pardon", 403 means "into the maze".
fn check_route(app: &App, req: Request<Incoming>) -> Resp {
    if app.trap.has_valid_pardon(&req) {
        Response::builder().status(204).body(full("")).unwrap()
    } else {
        text(403, "no valid pardon\n")
    }
}

fn stats_route(app: &App, req: &Request<Incoming>, peer: SocketAddr) -> Resp {
    // A loopback peer is only trusted when oblivion talks to clients
    // directly. Behind a front server every visitor arrives from
    // 127.0.0.1, so loopback proves nothing and a token is required.
    let directly_served = app.cfg.real_ip_header.is_none();
    let local = directly_served && peer.ip().is_loopback();
    let token_ok = app.cfg.stats_token.as_ref().is_some_and(|t| {
        req.headers()
            .get("x-obv-token")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| ct_eq(v.as_bytes(), t.as_bytes()))
    });
    if !local && !token_ok {
        return text(404, "not found\n");
    }
    Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "application/json")
        .body(full(app.stats.json()))
        .unwrap()
}

// Constant-time byte comparison for the stats token.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b)
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

// jsBait is an optional script tag for pages that can't be rewritten
// server-side. Only JS-executing bots see it; the raw-HTML honeypot in
// sub_filter/proxy mode remains the primary lure.
fn js_bait() -> Resp {
    let body = format!(
        "(function(){{var d=document.createElement(\"div\");\
         d.style.cssText=\"position:fixed;left:-9000px;top:-9000px\";\
         d.setAttribute(\"aria-hidden\",\"true\");\
         d.innerHTML='<a tabindex=\"-1\" href=\"/t/{}\">site index</a> <a tabindex=\"-1\" href=\"/t/{}\">data export</a>';\
         document.body.appendChild(d)}})();",
        tok(),
        tok()
    );
    Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "application/javascript")
        .body(full(body))
        .unwrap()
}

fn text(code: u16, body: &str) -> Resp {
    Response::builder()
        .status(code)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full(body.to_string()))
        .unwrap()
}

fn parse_flags() -> Result<Config, String> {
    let mut c = Config::default();
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        if arg == "--help" || arg == "-h" {
            print!("{USAGE}");
            std::process::exit(0);
        }
        let (key, inline) = match arg.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let mut take = |name: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match key.as_str() {
            "--listen" => c.listen = take("--listen")?,
            "--mode" => {
                c.mode = take("--mode")?;
                if c.mode != "sidecar" && c.mode != "proxy" {
                    return Err(format!("unknown mode {:?} (want sidecar or proxy)", c.mode));
                }
            }
            "--origin" => c.origin = take("--origin")?,
            "--secret-file" => c.secret_file = Some(take("--secret-file")?),
            "--trap-cookie" => c.trap_cookie = take("--trap-cookie")?,
            "--pardon-cookie" => c.pardon_cookie = take("--pardon-cookie")?,
            "--no-stream" => {
                // --no-stream and --no-stream=true disable streaming;
                // --no-stream=false keeps streaming on.
                match inline.as_deref() {
                    None => c.stream = false,
                    Some(v) => match v {
                        "false" | "0" | "no" | "off" => c.stream = true,
                        "true" | "1" | "yes" | "on" | "" => c.stream = false,
                        other => return Err(format!("bad --no-stream value {other:?}")),
                    },
                }
            }
            "--stream-cap" => c.stream_cap = parse_dur(&take("--stream-cap")?)?,
            "--drip-min" => c.drip_min = parse_dur(&take("--drip-min")?)?,
            "--drip-max" => c.drip_max = parse_dur(&take("--drip-max")?)?,
            "--links-min" => c.links_min = parse_num(&take("--links-min")?)?,
            "--links-max" => c.links_max = parse_num(&take("--links-max")?)?,
            "--paras-min" => c.paras_min = parse_num(&take("--paras-min")?)?,
            "--paras-max" => c.paras_max = parse_num(&take("--paras-max")?)?,
            "--max-conns" => c.max_conns = parse_num(&take("--max-conns")?)?,
            "--ip-ttl" => c.ip_ttl = parse_dur(&take("--ip-ttl")?)?,
            "--trap-ua" => {
                c.trap_ua = take("--trap-ua")?
                    .split(',')
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "--real-ip-header" => c.real_ip_header = Some(take("--real-ip-header")?),
            "--stats-token" => c.stats_token = Some(take("--stats-token")?),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    Ok(c)
}

// RFC 6265 token: no separators or control characters.
fn valid_cookie_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                | b'^' | b'_' | b'`' | b'|' | b'~'
                | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z')
        })
}

fn parse_num(s: &str) -> Result<usize, String> {
    s.parse::<usize>().map_err(|_| format!("bad number {s:?}"))
}

// parse_dur accepts 90s, 400ms, 2m, 1h, or a bare number of seconds.
fn parse_dur(s: &str) -> Result<Duration, String> {
    let (digits, mult) = if let Some(d) = s.strip_suffix("ms") {
        (d, 1u64)
    } else if let Some(d) = s.strip_suffix('s') {
        (d, 1_000)
    } else if let Some(d) = s.strip_suffix('m') {
        (d, 60_000)
    } else if let Some(d) = s.strip_suffix('h') {
        (d, 3_600_000)
    } else {
        (s, 1_000)
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| format!("bad duration {s:?} (want e.g. 90s, 400ms, 2m)"))?;
    let ms = n
        .checked_mul(mult)
        .ok_or_else(|| format!("duration {s:?} overflows"))?;
    Ok(Duration::from_millis(ms))
}

// load_secret reads or creates the HMAC secret used to sign cookies, so
// trapped state survives restarts without any external database. An
// existing file is never overwritten: only a missing one is created.
fn load_secret(explicit: Option<&str>) -> Result<Vec<u8>, String> {
    use std::io::ErrorKind;
    use std::os::unix::fs::OpenOptionsExt;
    let path = match explicit {
        Some(p) => std::path::PathBuf::from(p),
        None => {
            let base = std::env::var("XDG_STATE_HOME")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| {
                    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".into());
                    std::path::PathBuf::from(home).join(".local/state")
                });
            base.join("oblivion/secret.key")
        }
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| format!("secret file {} is not ASCII hex text", path.display()))?;
            let key = util::hex_decode(text)
                .ok_or_else(|| format!("bad secret file {}", path.display()))?;
            if key.len() < 32 {
                return Err(format!("secret file {} too short", path.display()));
            }
            Ok(key)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut key = vec![0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rng(), &mut key);
            std::fs::create_dir_all(path.parent().unwrap()).map_err(|err| {
                format!("cannot create {}: {err}", path.parent().unwrap().display())
            })?;
            let hexs = util::hex_encode(&key);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, hexs.as_bytes()))
                .map_err(|err| {
                    if err.kind() == ErrorKind::AlreadyExists {
                        format!("secret file {} appeared mid-generation, retry", path.display())
                    } else {
                        format!("cannot write {}: {err}", path.display())
                    }
                })?;
            eprintln!("oblivion: generated new secret at {}", path.display());
            Ok(key)
        }
        Err(e) => Err(format!("cannot read secret file {}: {e}", path.display())),
    }
}
