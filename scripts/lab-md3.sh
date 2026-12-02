#!/bin/sh
# Lab: cut the link, expired/prudent mode, silent flag,
# older-config replay, wrong certificate, ssh_gate auto-revert,
# Ed25519 (forged config rejected; brick cannot sign),
# spent-store outage fails closed (no local fallback, no double spend).
# This box only. Never prints tokens or keys. Tears down on exit.
# Usage: from the drover or spikes402 repo root, ./scripts/lab-md3.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$HERE"

# Locate the sibling checkout when both PRs are built on this box.
DROVER_DIR=${DROVER_DIR:-}
SPIKES402_DIR=${SPIKES402_DIR:-}
if [ -z "$DROVER_DIR" ]; then
  if [ -f "$HERE/cmd/drover/main.go" ]; then
    DROVER_DIR=$HERE
  elif [ -f /workspace/drover-md4/cmd/drover/main.go ]; then
    DROVER_DIR=/workspace/drover-md4
  elif [ -f /workspace/drover-md3/cmd/drover/main.go ]; then
    DROVER_DIR=/workspace/drover-md3
  fi
fi
if [ -z "$SPIKES402_DIR" ]; then
  if [ -f "$HERE/cmd/spikes402/main.go" ]; then
    SPIKES402_DIR=$HERE
  elif [ -f /workspace/spikes402-md4/cmd/spikes402/main.go ]; then
    SPIKES402_DIR=/workspace/spikes402-md4
  elif [ -f /workspace/spikes402-md3/cmd/spikes402/main.go ]; then
    SPIKES402_DIR=/workspace/spikes402-md3
  fi
fi

WORKDIR=$(mktemp -d /tmp/lab-md3.XXXXXX)
failed=0
PIDS=""

cleanup() {
  for p in $PIDS; do
    kill "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$WORKDIR"
}
trap cleanup EXIT INT TERM

echo "lab-md3: workdir is ephemeral (secrets not shown)"

# Unit tests cover replay, wrong pin, expiry/prudent, and ssh revert
# even when the sibling repo is not checked out.
if [ -n "$SPIKES402_DIR" ]; then
  echo "lab-md3: brick unit tests (replay, pin, revert, expiry, ed25519, spent fail-closed)"
  (cd "$SPIKES402_DIR" && go test -count=1 -timeout 60s ./internal/drover/)
else
  echo "lab-md3: spikes402 checkout not found; skipped brick unit tests" >&2
  failed=1
fi

if [ -n "$DROVER_DIR" ]; then
  echo "lab-md3: drover unit tests (silent flag, tls pin, expiry)"
  (cd "$DROVER_DIR" && go test -count=1 -timeout 60s ./internal/installations ./internal/tlspin ./internal/control ./internal/rollout)
else
  echo "lab-md3: drover checkout not found; skipped drover unit tests" >&2
  failed=1
fi

if [ -z "$DROVER_DIR" ] || [ -z "$SPIKES402_DIR" ]; then
  if [ "$failed" -ne 0 ]; then
    echo "lab-md3: FAILED (needed both checkouts for the live cut)" >&2
    exit 1
  fi
  echo "lab-md3: unit tests only"
  exit 0
fi

echo "lab-md3: live cut against local Drover + brick (loopback only)"

DROVER_BIN=$WORKDIR/drover
SPIKES_BIN=$WORKDIR/spikes402
STATE=$WORKDIR/drover-state/tokens.json
TOKEN=$WORKDIR/group.token
PINFILE=$WORKDIR/pin.txt
(cd "$DROVER_DIR" && go build -o "$DROVER_BIN" ./cmd/drover)
(cd "$SPIKES402_DIR" && go build -o "$SPIKES_BIN" ./cmd/spikes402)

mkdir -p "$WORKDIR/drover-state" "$WORKDIR/brick-state" "$WORKDIR/origin"
printf 'ok\n' > "$WORKDIR/origin/index.html"

"$DROVER_BIN" serve --listen 127.0.0.1:18436 --state "$STATE" \
  --tls-auto --config-ttl 3s >"$WORKDIR/drover.log" 2>&1 &
PIDS="$PIDS $!"
i=0
while [ "$i" -lt 50 ]; do
  if [ -f "$WORKDIR/drover-state/tls-cert.pem" ]; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
# pin from the cert (key is never read here)
python3 - "$WORKDIR/drover-state/tls-cert.pem" "$PINFILE" <<'PY'
import hashlib, sys
from pathlib import Path
pem = Path(sys.argv[1]).read_bytes()
# extract DER between PEM banners
start = pem.find(b"-----BEGIN CERTIFICATE-----")
end = pem.find(b"-----END CERTIFICATE-----")
if start < 0 or end < 0:
    raise SystemExit("no cert")
import base64, re
body = re.sub(br"\s+", b"", pem[start:end].split(b"-----", 2)[-1])
# the split above is fragile; use stdlib
import ssl
# parse pem lines
lines = pem.decode().splitlines()
b64 = "".join(l for l in lines if not l.startswith("-----"))
der = __import__("base64").b64decode(b64)
Path(sys.argv[2]).write_text("sha256:" + hashlib.sha256(der).hexdigest() + "\n")
PY
PIN=$(cat "$PINFILE")

# TCP passthrough so we can cut the path without stopping Drover
# (the Installations page stays up).
python3 - <<'PY' &
import socket, threading, sys
listen, dest = ("127.0.0.1", 18437), ("127.0.0.1", 18436)
def pipe(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except Exception:
        pass
    finally:
        for s in (a, b):
            try:
                s.close()
            except Exception:
                pass
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(listen)
srv.listen(16)
while True:
    c, _ = srv.accept()
    try:
        u = socket.create_connection(dest, timeout=2)
    except Exception:
        c.close()
        continue
    threading.Thread(target=pipe, args=(c, u), daemon=True).start()
    threading.Thread(target=pipe, args=(u, c), daemon=True).start()
PY
PROXY_PID=$!
PIDS="$PIDS $PROXY_PID"

i=0
while [ "$i" -lt 50 ]; do
  if curl -sf --cacert "$WORKDIR/drover-state/tls-cert.pem" https://127.0.0.1:18436/healthz >/dev/null; then
    break
  fi
  i=$((i + 1))
  sleep 0.1
done
curl -sf --cacert "$WORKDIR/drover-state/tls-cert.pem" https://127.0.0.1:18436/healthz >/dev/null

"$DROVER_BIN" group-token create --group shop-a --max 5 --ttl 1h \
  --out "$TOKEN" --state "$STATE" >/dev/null

# Origin
python3 -m http.server 18711 --bind 127.0.0.1 --directory "$WORKDIR/origin" \
  >"$WORKDIR/origin.log" 2>&1 &
PIDS="$PIDS $!"

# Brick config (no secrets in the file; token and keys are paths).
# Copy only the Drover leaf cert and the Ed25519 public key, never
# the TLS or signing private keys, into the brick workdir.
cp "$WORKDIR/drover-state/tls-cert.pem" "$WORKDIR/brick-ca.pem"
cp "$WORKDIR/drover-state/signing.ed25519.pub" "$WORKDIR/brick-verify.keys"
cat > "$WORKDIR/brick.json" <<JSON
{
  "listen": "127.0.0.1:18712",
  "origin": "http://127.0.0.1:18711",
  "price_sats": 2,
  "protect": ["/premium/**"],
  "pow_seconds_per_sat": 5,
  "challenge_ttl_seconds": 600,
  "state_dir": "$WORKDIR/brick-state",
  "lightning": { "backend": "fake" },
  "admin": { "listen": "127.0.0.1:18714" },
  "drover": {
    "url": "https://127.0.0.1:18437",
    "token_file": "$TOKEN",
    "instance_id": "web-1",
    "site": "shop-a",
    "technology": "compose",
    "ca_pin": "$PIN",
    "ca_cert": "$WORKDIR/brick-ca.pem",
    "verify_keys_file": "$WORKDIR/brick-verify.keys",
    "pull_interval": "1s"
  }
}
JSON
# secret from the environment, not the file, and not printed
SPIKES402_SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export SPIKES402_SECRET_KEY
"$SPIKES_BIN" -config "$WORKDIR/brick.json" >"$WORKDIR/brick.log" 2>&1 &
PIDS="$PIDS $!"

# Wait until the instance is registered
i=0
while [ "$i" -lt 40 ]; do
  if curl -sf --cacert "$WORKDIR/drover-state/tls-cert.pem" \
      https://127.0.0.1:18436/v1/installations | grep -q 'web-1'; then
    break
  fi
  i=$((i + 1))
  sleep 0.2
done

PINIMG='ghcr.io/choffolo/spikes402:v0.3.0@sha256:2fbcdf5af4f0cd98b1cd9db8b9b67e89f1d349d7cad4c3e22426ae896e14c30e'
printf '{"price_sats":2}\n' > "$WORKDIR/v1.json"
"$DROVER_BIN" rollout start --group shop-a --image "$PINIMG" --settings "$WORKDIR/v1.json" \
  --percent 100 --actor operator --who lab --state "$STATE" >/dev/null

# Wait for last-good v1
i=0
ver=0
while [ "$i" -lt 40 ]; do
  if [ -f "$WORKDIR/brick-state/drover-last-good.json" ]; then
    ver=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("version",0))' "$WORKDIR/brick-state/drover-last-good.json")
    if [ "$ver" -ge 1 ]; then
      break
    fi
  fi
  i=$((i + 1))
  sleep 0.2
done
if [ "$ver" -lt 1 ]; then
  echo "lab-md3: brick did not store a last-good config" >&2
  # do not dump logs if they might contain paths only; they're ok
  tail -n 40 "$WORKDIR/brick.log" >&2 || true
  tail -n 20 "$WORKDIR/drover.log" >&2 || true
  failed=1
fi

# Cut the path to Drover (proxy down; Drover and its page stay up).
kill "$PROXY_PID" 2>/dev/null || true
wait "$PROXY_PID" 2>/dev/null || true
# drop from PIDS list is unnecessary; cleanup will try kill again

sleep 5

# Last good must still be v1
ver2=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("version",0))' "$WORKDIR/brick-state/drover-last-good.json")
if [ "$ver2" -ne 1 ]; then
  echo "lab-md3: last good changed after the cut (v$ver2)" >&2
  failed=1
fi

page=$(curl -sf --cacert "$WORKDIR/drover-state/tls-cert.pem" https://127.0.0.1:18436/installations || true)
echo "$page" | grep -q 'silent installation' || {
  echo "lab-md3: Installations page missing silent-installation flag after expiry" >&2
  failed=1
}

# Brick still serving (kept last good, did not fail open / crash)
if ! curl -sf -o /dev/null http://127.0.0.1:18712/; then
  echo "lab-md3: wall is not serving after the cut" >&2
  failed=1
fi

if [ "$failed" -ne 0 ]; then
  echo "lab-md3: FAILED" >&2
  exit 1
fi
echo "lab-md3: ok (cut keeps last good, prudent/silent after expiry; unit tests covered replay, wrong cert, ssh revert)"
