# Dry-run rig

A minimal reproduction of the sidecar deployment, for testing oblivion
end to end without installing nginx.

- `origin/` — a tiny static site, including the politeness `robots.txt`
  with `Disallow: /t/`.
- `front-standin.py` — a small Python front server implementing the
  semantics of `deploy/nginx.conf.example` 1:1 (UA map, signed-cookie
  map, `/t/*` routing, honeypot injection). The real nginx does this in
  ~10 lines of config; this exists so the rig runs anywhere.
- `run-demo.sh` — starts origin (:8090), oblivion (:8991), and the front
  stand-in (:8081), then walks four visitors through the site.

## Run

```
cargo build --release
demo/run-demo.sh
```

Expected outcome:

| visitor | result |
|---|---|
| normal human | real site + invisible honeypot in the HTML |
| GPTBot (polite) | reads robots.txt, browses freely, never trapped |
| honeypot follower | maze on entry, maze on every path after |
| Bytespider | maze on sight |
| anyone that reads | `/t/escape` issues a signed 7-day pardon |
