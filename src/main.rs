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
use hyper::header::CONTENT_TYPE;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;

use crate::maze::Maze;
use crate::proxy::OriginProxy;
use crate::stats::Stats;
use crate::trap::Trap;
use crate::util::{full, tok, BoxError, RespBody};

type Resp = Response<RespBody>;

const USAGE: &str = "\
oblivion — a web tarpit that feeds AI agents and bots into an endless maze

USAGE: oblivion [FLAGS]

  --listen <addr>        listen address (default 127.0.0.1:8991)
  --mode <sidecar|proxy> sidecar: front server routes to oblivion (default)
                         proxy: oblivion fronts the origin directly
  --origin <url>         origin to protect in proxy mode (http://127.0.0.1:8080)
  --secret-file <path>   HMAC secret file (default: XDG state dir)
  --trap-cookie <name>   cookie marking trapped clients (obv_trap)
  --pardon-cookie <name> signed pardon cookie for humans (obv_pardon)
  --no-stream            finite maze pages instead of endless streams
  --stream-cap <dur>     max duration of one streamed response (90s)
  --drip-min <dur>       min pause between streamed paragraphs (80ms)
  --drip-max <dur>       max pause between streamed paragraphs (400ms)
  --links-min <n>        min maze links per page (8)
  --links-max <n>        max maze links per page (24)
  --paras-min <n>        min paragraphs per maze page (4)
  --paras-max <n>        max paragraphs per maze page (10)
  --trap-ua <list>       comma-separated UA substrings trapped on sight (bytespider)
  --real-ip-header <h>   read client IP from this header (e.g. X-Forwarded-For)
  --stats-token <tok>    allow non-local /stats access with this token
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
    let proxy = if cfg.mode == "proxy" {
        Some(OriginProxy::new(&cfg.origin))
    } else {
        None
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
        "oblivion: mode={} listen={} stream={}",
        app.cfg.mode, listen, app.maze.stream
    );
    if app.cfg.mode == "proxy" {
        eprintln!("oblivion: proxying to {}", app.cfg.origin);
    }

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                eprintln!("oblivion: accept error: {e}");
                continue;
            }
        };
        let app = app.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let app = app.clone();
                async move { route(app, req, peer).await }
            });
            if let Err(e) = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), svc)
                .await
            {
                eprintln!("oblivion: connection error: {e}");
            }
        });
    }
}

async fn route(app: Arc<App>, req: Request<Incoming>, peer: SocketAddr) -> Result<Resp, Infallible> {
    Ok(handle(app, req, peer).await)
}

async fn handle(app: Arc<App>, req: Request<Incoming>, peer: SocketAddr) -> Resp {
    let path = req.uri().path();
    match path {
        "/health" => return text(200, "ok\n"),
        "/stats" => return stats_route(&app, &req, peer),
        "/oblivion.js" => return js_bait(),
        "/t/escape" => return escape_route(&app),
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
        // any path at all belongs to the maze — not just /t/*.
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
        app.trap.mark(hm, &ip);
    }

    let body: RespBody = if app.maze.stream {
        app.stats.streamed.fetch_add(1, Ordering::Relaxed);
        app.stats.active_streams.fetch_add(1, Ordering::Relaxed);
        let head = app.maze.stream_head();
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

fn escape_route(app: &App) -> Resp {
    let mut builder = Response::builder()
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

fn stats_route(app: &App, req: &Request<Incoming>, peer: SocketAddr) -> Resp {
    let local = peer.ip().is_loopback();
    let token_ok = app.cfg.stats_token.as_ref().is_some_and(|t| {
        req.headers()
            .get("x-obv-token")
            .and_then(|v| v.to_str().ok())
            == Some(t.as_str())
            || req
                .uri()
                .query()
                .map(|q| q.split('&').any(|kv| kv == format!("token={t}")))
                .unwrap_or(false)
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

// jsBait is an optional script tag for pages that can't be rewritten
// server-side. Only JS-executing bots see it; the raw-HTML honeypot in
// sub_filter/proxy mode remains the primary lure.
fn js_bait() -> Resp {
    let body = format!(
        "(function(){{var d=document.createElement(\"div\");\
         d.style.cssText=\"position:fixed;left:-9000px;top:-9000px\";\
         d.setAttribute(\"aria-hidden\",\"true\");\
         d.innerHTML='<a href=\"/t/{}\">site index</a> <a href=\"/t/{}\">data export</a>';\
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
            "--no-stream" => c.stream = false,
            "--stream-cap" => c.stream_cap = parse_dur(&take("--stream-cap")?)?,
            "--drip-min" => c.drip_min = parse_dur(&take("--drip-min")?)?,
            "--drip-max" => c.drip_max = parse_dur(&take("--drip-max")?)?,
            "--links-min" => c.links_min = parse_num(&take("--links-min")?)?,
            "--links-max" => c.links_max = parse_num(&take("--links-max")?)?,
            "--paras-min" => c.paras_min = parse_num(&take("--paras-min")?)?,
            "--paras-max" => c.paras_max = parse_num(&take("--paras-max")?)?,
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
    Ok(Duration::from_millis(n * mult))
}

// load_secret reads or creates the HMAC secret used to sign cookies, so
// trapped state survives restarts without any external database.
fn load_secret(explicit: Option<&str>) -> Result<Vec<u8>, String> {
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
    if let Ok(hexs) = std::fs::read_to_string(&path) {
        let key = util::hex_decode(&hexs)
            .ok_or_else(|| format!("bad secret file {}", path.display()))?;
        if key.len() < 32 {
            return Err(format!("secret file {} too short", path.display()));
        }
        return Ok(key);
    }
    let mut key = vec![0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut key);
    std::fs::create_dir_all(path.parent().unwrap())
        .map_err(|e| format!("cannot create {}: {e}", path.parent().unwrap().display()))?;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| {
            std::io::Write::write_all(&mut f, util::hex_encode(&key).as_bytes())
        })
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    eprintln!("oblivion: generated new secret at {}", path.display());
    Ok(key)
}
