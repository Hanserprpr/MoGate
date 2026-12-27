#!/usr/bin/env bash
# Optional real uWSGI and SCGI integration. The container installs the Debian
# package in its own ephemeral filesystem. No project paths are mounted.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$(mktemp -d "${TMPDIR:-/tmp}/mogate-wsgi.XXXXXXXX")
root=$(cd "$root" && pwd -P)
container=""
cleanup() {
  if [[ -n "$container" ]]; then docker stop --time 3 "$container" >/dev/null || true; fi
  rm -f "$root/app.py"
  rmdir "$root"
}
trap cleanup EXIT
cat >"$root/app.py" <<'PY'
def application(env, start_response):
    data = env["wsgi.input"].read(int(env["CONTENT_LENGTH"]))
    parts = [env[k] for k in ("REQUEST_METHOD", "PATH_INFO", "QUERY_STRING", "HTTP_X_APP_TEST")]
    body = "|".join(parts).encode() + b"|" + data
    start_response("201 Created", [("Content-Type", "text/plain"), ("X-Backend", "uwsgi")])
    return [body]
PY
chmod 644 "$root/app.py"
container=$(docker run --rm --detach --publish 127.0.0.1::3031 --publish 127.0.0.1::3032 \
  --mount "type=bind,src=$root/app.py,dst=/app.py,readonly" debian:bookworm-slim sh -ec '
    export DEBIAN_FRONTEND=noninteractive
    apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -qq update
    apt-get -o Acquire::Retries=1 -o Acquire::http::Timeout=15 -qq install --no-install-recommends -y uwsgi-plugin-python3 python3-minimal >/dev/null
    exec uwsgi --plugin python3 --uid nobody --gid nogroup --need-app --wsgi-file /app.py --socket :3031 --scgi-socket :3032 --die-on-term
  ')
ready=false
for attempt in {1..120}; do
  if ! docker inspect "$container" >/dev/null 2>&1; then break; fi
  if docker logs "$container" 2>&1 | grep -q 'WSGI app .* ready'; then ready=true; break; fi
  sleep 1
done
if [[ "$ready" != true ]]; then
  docker logs "$container" >&2
  exit 1
fi
MOGATE_TEST_UWSGI_ADDRESS=$(docker port "$container" 3031/tcp)
MOGATE_TEST_SCGI_ADDRESS=$(docker port "$container" 3032/tcp)
export MOGATE_TEST_UWSGI_ADDRESS MOGATE_TEST_SCGI_ADDRESS
go test ./internal/proxy -run '^TestWSGIIntegration$' -count=1 -v || { docker logs "$container" >&2; exit 1; }
