#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp -d)"
name="skyski-msn-smoke-$$"
image="skyski-msn:offline-smoke"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
mkdir -m 700 "$tmp/data" "$tmp/config"
cp config.example.json "$tmp/config/config.json"
export SKYSKI_MSN_ADMIN_KEY="synthetic-management-test-key-1234567890"
docker compose config --quiet
docker build -t "$image" .
docker run --name "$name" -d --network host --user "$(id -u):$(id -g)" --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true \
  -e SKYSKI_MSN_ADMIN_KEY -v "$tmp/config:/config:ro" -v "$tmp/data:/data" \
  "$image" --config /config/config.json --state-dir /data --management-port 18776
python - <<'PY'
import json,time,urllib.request,os
base="http://127.0.0.1:18776"
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
# No credentials or public connections are required by this smoke run.
for i in range(80):
    try:
        with opener.open(base+"/healthz",timeout=1) as r:
            assert json.load(r)=={"ok":True}
        break
    except OSError:
        time.sleep(.25)
else:
    raise RuntimeError("Management health did not become ready")
req=urllib.request.Request(base+"/api/status",data=b"{}",headers={
    "Authorization":"Bearer "+os.environ["SKYSKI_MSN_ADMIN_KEY"],
    "Origin":base,"X-Skyski-Request":"1","Content-Type":"application/json"})
with opener.open(req,timeout=5) as r:
    status=json.load(r)
assert status["state"]=="offline"
assert status["adapters"]=={"email":"disabled","telegram":"disabled"}
print("Docker offline management check passed.")
PY
docker stop -t 30 "$name"
test "$(docker inspect --format '{{.State.ExitCode}}' "$name")" = 0
test -f "$tmp/data/outbox.sqlite"
