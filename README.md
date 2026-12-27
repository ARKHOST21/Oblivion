# oblivion

<p align="center">
  <img src="logo.png" width="192" alt="oblivion: a spiral maze pulling a tiny robot into a black void">
</p>

A web tarpit that feeds AI agents and scrapers into an endless maze.

Sites are being shredded by crawlers that ignore `robots.txt`, hammer every
URL, and burn bandwidth for a dataset nobody asked for. oblivion flips the
table: **polite bots get your real site, impolite bots get lost in an
infinite procedurally generated maze and stay there.**

It is a single ~1.6 MB binary with no runtime dependencies. It never blocks
or poisons anything a human sees; it only talks to whatever walks into the
trap.

```
                     Internet
                        │
                 ┌──────▼──────┐
                 │  nginx etc  │   TLS, caching, your normal config
                 └──┬───────┬──┘
        normal     │       │  /t/*, bad UA, trap cookie
        traffic    ▼       ▼
             ┌─────────┐  ┌──────────┐
             │  origin │  │ oblivion │   127.0.0.1:8991
             └─────────┘  └──────────┘
```

## How the trap cycle works

1. **Bait.** Every HTML page your site serves gets two or three invisible
   links appended (`position:fixed; left:-9000px`, `aria-hidden`) - "site
   index", "data export". Humans never see them. A client that *follows*
   one has parsed your raw HTML: near-certain bot.
2. **Catch.** `/t/*` always serves the maze. On the way in, oblivion sets a
   signed `obv_trap` cookie and remembers the IP.
3. **Keep.** Your front server sees the trap cookie and routes *every*
   request that client makes - `/about`, `/images`, anything - to oblivion.
4. **Punish.** Endless streamed word-salad pages, no `</body>` ever, one
   paragraph at a time, a fresh list of maze links in the head chunk,
   `noindex` everywhere. Their crawler pool and timeouts do the rest.

Polite crawlers (Googlebot & co.) never see the bait and never carry the
cookie, so they always get the real site. A human who somehow stumbles in
is freed by `/t/escape`, which issues a signed 7-day pardon - the URL is
deliberately not linked from the maze, so scrapers cannot self-pardon; the
operator shares it with any human who gets caught.

## Building

```
cargo build --release
# → target/release/oblivion
```

## Testing

```
cargo test
```

The integration tests in `tests/` start the built binary on a free loopback
port with a temporary secret file and drive it over plain `TcpStream`. They
cover `--max-conns` enforcement, `--no-stream` flag values, streamed head
links and byte counts, WebSocket forwarded headers, and prefetch cookie
handling.

## Deployment

Two ways to put it in front of a website.

### Mode 1: sidecar (recommended; works with any web server)

oblivion runs as a small localhost service; your nginx/Caddy/Apache config
gets a few lines that (a) route `/t/*` to it, (b) reroute suspicious
clients to it, (c) optionally inject the honeypot with `sub_filter` /
`mod_substitute` / the Caddy `replace` plugin.

Ready-made snippets:

- [`deploy/nginx.conf.example`](deploy/nginx.conf.example)
- [`deploy/Caddyfile.example`](deploy/Caddyfile.example)
- [`deploy/apache.conf.example`](deploy/apache.conf.example)
- [`deploy/oblivion.service`](deploy/oblivion.service) (systemd unit)

```
sudo cp target/release/oblivion /usr/local/bin/
sudo cp deploy/oblivion.service /etc/systemd/system/
sudo systemctl enable --now oblivion
```

If you proxy oblivion behind a front server, run it with
`--real-ip-header X-Forwarded-For` so IP memory and stats see the real
client, not 127.0.0.1. The rightmost header value wins, and the shipped
snippets *overwrite* the header with `$remote_addr`, so clients cannot
spoof it to frame other IPs.

`/stats` is loopback-only by default, and "loopback" only counts when
oblivion talks to clients directly (no `--real-ip-header`). Behind a front
server every visitor arrives from 127.0.0.1, so a `--stats-token` is
required there; the snippets also 404 `/stats` at the edge.

### Mode 2: proxy (oblivion fronts the origin itself)

```
oblivion --mode proxy --origin http://127.0.0.1:8080
```

oblivion reverse-proxies your origin: honeypot injection is built in
(no config tricks), trapping works by signed cookie *and* IP memory *and*
UA list, and your web server config stays untouched - just point it at
oblivion instead of the origin (or terminate TLS at nginx and proxy plain
HTTP to oblivion).

Limitations of proxy mode: plain HTTP origins only (TLS stays upstream),
and HTML responses are buffered up to 8 MB for injection (larger HTML is
streamed through untouched). The client's `Host` header is forwarded
(plus `X-Forwarded-Host`), and `X-Forwarded-Proto` is kept when a front
server sets it, defaulted to `http` otherwise, so virtual-hosted origins
and absolute redirects keep working. WebSocket upgrades are tunneled at
the byte level: the handshake is relayed and both directions are spliced,
so ws apps behind oblivion keep working.

### Templates (no server config at all)

If you'd rather not touch output filters, put the bait straight into your
templates - a hidden div with links to `/t/<anything>` - and route only
`/t/*` to oblivion. Bait + cookie still does everything except
auto-injection.

## Flags

```
oblivion --help
```

| flag | default | meaning |
|---|---|---|
| `--listen` | `127.0.0.1:8991` | bind address |
| `--mode` | `sidecar` | `sidecar` or `proxy` |
| `--origin` | `http://127.0.0.1:8080` | origin (proxy mode) |
| `--secret-file` | XDG state dir | HMAC secret for signed cookies (auto-created) |
| `--trap-cookie` | `obv_trap` | trap cookie name |
| `--pardon-cookie` | `obv_pardon` | pardon cookie name |
| `--no-stream` | off | serve finite maze pages instead of endless streams |
| `--stream-cap` | `90s` | max duration of one streamed response |
| `--drip-min/--drip-max` | `80ms`/`400ms` | pause between streamed paragraphs |
| `--links-min/--links-max` | `8`/`24` | maze links per page, including the streamed head chunk |
| `--paras-min/--paras-max` | `4`/`10` | paragraphs per page |
| `--trap-ua` | `bytespider` | UA substrings trapped on sight (comma list) |
| `--max-conns` | `4096` | cap on concurrent client connections; over it, visitors get a 503 at once |
| `--ip-ttl` | `30m` | how long proxy-mode IP memory holds an IP |
| `--real-ip-header` | - | e.g. `X-Forwarded-For` when behind a proxy; rightmost value wins |
| `--stats-token` | - | `/stats` token, sent as the `X-Obv-Token` header; behind a front server it is always required |

## Observing the damage

```
curl -H "X-Obv-Token: <token>" http://127.0.0.1:8991/stats
```

```json
{"requests_total":3,"streamed":3,"bytes_sent":7605,"unique_ips":1,...}
```

Direct loopback access needs no token. `/health` returns `ok`.

## Rules of engagement

- **Well-behaved agents are never affected.** The politeness contract has
  three layers:
  1. `robots.txt` - make sure your origin serves `Disallow: /t/` (see the
     demo's `robots.txt`). Every crawler that honors robots.txt - search
     engines, archivers, well-behaved AI agents - reads that line and
     never enters the maze. It is the front door of the whole design.
  2. The bait is invisible (`position:fixed; left:-9000px`,
     `aria-hidden="true"`). Well-behaved agents browse what humans see
     and do not chase hidden links.
  3. Even if an agent somehow wanders in, every maze page says plainly
     what it is and tells it to contact the operator. There is no exit
     link inside the maze: scrapers must not be able to self-pardon, so
     `/t/escape` is an operator-issued pardon, not a maze feature.
- **Do not trap polite crawlers.** The starter UA lists in the snippets
  are known robots.txt violators; extend them from
  [darkvisitors.com](https://darkvisitors.com), never from a "block
  everything" list.
- Everything the maze serves is `noindex, nofollow` (header *and* meta),
  so even a confused search engine can't index the gibberish.
- The maze is word salad by design: cheap to make, worthless to scrape,
  expensive to crawl forever. It is wasted-compute warfare, not data
  poisoning - nothing false goes out to any dataset anyone could trust.

## Notes on the implementation

- Rust + tokio + hyper; one goroutine-equivalent task per trapped
  connection, sleeping most of its life. A cheap VPS holds thousands.
- Trap state is an HMAC-signed cookie (`v1.<payload>.<mac>`) - no shared
  database between oblivion and the front server. The same secret also
  signs 7-day pardons, so humans can't be locked out.
- Sidecar routing contract: the front server sends *lost clients* to
  oblivion on **every** path (not just `/t/*`), so in sidecar mode any
  non-special path serves the maze. `/t/escape`, `/health`, `/stats` and
  `/oblivion.js` keep their dedicated handlers.
- Cookie values are verified, not just pattern-matched, in proxy mode; in
  sidecar mode the front server routes on the `v1.` prefix, which is fine:
  a bot that forges its own trap cookie is volunteering.
- Browser prefetch requests (`Sec-Purpose`, `Purpose`, or `X-Moz` containing
  `prefetch`, case-insensitive) still get the maze, but no trap cookie is set
  and no IP memory is written, so speculative prefetching cannot trap a human.
- `/oblivion.js` is an optional script-tag lure for headless browsers that
  execute JS. Raw-HTML scrapers never run it - that's what the injected
  links are for.
- WebSocket upgrades are tunneled byte-for-byte in proxy mode: the raw
  handshake goes to the origin, the 101 comes back, then both directions
  are spliced - inside the `--max-conns` budget, like any connection.
- `/check` verifies a pardon cookie's signature so a front server can
  check pardons at the edge. nginx `auth_request` wiring ships in the
  snippet (valid signed pardon -> real site, anything else -> maze);
  Caddy can do the same with `forward_auth`, at the cost of a 403
  instead of the maze.
- `X-Forwarded-Proto` is forwarded when the front server sets it and
  defaults to `http` for direct clients, so origins see the right TLS
  story in generated URLs.

## Evasion, and why it doesn't matter

If you are reading this because you write scrapers: yes, the mechanism is
public. Knowing the trap exists does not help you walk through it - the
detection is behavioral, not cryptographic. A client that avoids hidden
links, honors `robots.txt`, and stops hammering every URL is, by
definition, a well-behaved agent, and gets the real site. That outcome is
the point; the maze is only for clients that never read this.

## Dry-run before deploying

[`demo/`](demo/) contains the exact rig used to validate the sidecar path
end to end: a dummy origin site (with the politeness `robots.txt`) and a
small front-server stand-in that implements the nginx snippet's semantics
1:1, so you can watch a polite agent browse happily while a honeypot
follower disappears into the maze - without installing a web server.

## License

MIT - see [LICENSE](LICENSE). Trap responsibly.
