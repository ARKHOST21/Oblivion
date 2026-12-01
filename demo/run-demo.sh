#!/usr/bin/env bash
# End-to-end dry run of the sidecar path - see demo/README.md.
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release --quiet
OBLIVION="../target/release/oblivion"

python3 -m http.server 8090 --directory origin >/dev/null 2>&1 & ORIGIN=$!
$OBLIVION --listen 127.0.0.1:8991 --no-stream --real-ip-header X-Forwarded-For \
    --stats-token demotoken \
    --secret-file /tmp/oblivion-demo-secret.key >/dev/null 2>&1 & OBV=$!
python3 front-standin.py >/dev/null 2>&1 & FRONT=$!
trap 'kill $ORIGIN $OBV $FRONT 2>/dev/null || true' EXIT
sleep 0.7

F=http://127.0.0.1:8081
JAR=/tmp/oblivion-demo-jar.txt
rm -f "$JAR"

echo "[1] normal visitor:"
curl -s "$F/" | sed 's/<[^>]*>//g' | grep -v '^\s*$' | head -2 || true
echo "    honeypot in HTML: $(curl -s "$F/" | grep -c 'aria-hidden="true"' || true)"

echo "[2] polite agent (GPTBot):"
curl -s "$F/robots.txt" | grep Disallow || true
curl -s -A "GPTBot/1.1" "$F/about.html" | grep -o '<h1>[^<]*</h1>' || true
echo "    cookies offered: $(curl -si -A 'GPTBot/1.1' "$F/about.html" | grep -ci 'set-cookie' || true)"

echo "[3] bad agent follows hidden link:"
T=$(curl -s "$F/" | grep -o '/t/[0-9a-f]*' | head -1)
echo "    link: $T"
curl -s -c "$JAR" "$F$T" | grep -o '<title>[^<]*</title>' || true

echo "[4] same agent now requests /about.html:"
curl -s -b "$JAR" "$F/about.html" | grep -o '<title>[^<]*</title>' || true

echo "[5] Bytespider on sight:"
curl -s -A "Mozilla/5.0 (compatible; Bytespider)" "$F/about.html" | grep -o '<title>[^<]*</title>' || true

echo "[6] after /t/escape:"
curl -s -b "$JAR" -c "$JAR" "$F/t/escape" >/dev/null || true
curl -s -b "$JAR" "$F/about.html" | grep -o '<h1>[^<]*</h1>' || true

echo "[7] stats:"
echo "    without token:  HTTP $(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8991/stats)"
echo "    with token:     $(curl -s -H 'X-Obv-Token: demotoken' http://127.0.0.1:8991/stats)"
echo
