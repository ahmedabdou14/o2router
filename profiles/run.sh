#!/usr/bin/env bash
# Boots profiles/<name>/ locally: the gateway, the dashboard when the profile has
# an o2router-ui.yaml, and dev/mock-upstream as every profile's provider.
# Usage: profiles/run.sh [name]   (default: enterprise)
set -euo pipefail
set +x
umask 077

name="${1:-enterprise}"
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
src_dir="${repo_root}/profiles/${name}"

if [ ! -f "${src_dir}/o2router.yaml" ]; then
  echo "Unknown profile '${name}'. Available profiles:" >&2
  for d in "${repo_root}"/profiles/*/; do
    [ -f "${d}o2router.yaml" ] && basename "$d" >&2
  done
  exit 1
fi

host="${APP_HOST:-127.0.0.1}"
port="${O2ROUTER_PORT:-8888}"
ui_port="${O2ROUTER_UI_PORT:-8082}"
admin_listen="127.0.0.1:8081"
mock_port="${MOCK_UPSTREAM_PORT:-18090}"
log_level="${LOG_LEVEL:-info}"
with_ui=false
[ -f "${src_dir}/o2router-ui.yaml" ] && with_ui=true

# Local, dev-only values for every env.* reference the profiles use.
random_secret() {
  python3 -I -c 'import secrets; print(secrets.token_urlsafe(24))'
}
is_loopback_host() {
  case "$1" in
    127.0.0.1|localhost|::1|"[::1]") return 0 ;;
    *) return 1 ;;
  esac
}
if [ "${with_ui}" = true ] && ! is_loopback_host "${host}" && [ -z "${O2ROUTER_ADMIN_PASSWORD:-}" ]; then
  echo "Refusing to expose the dashboard on non-loopback host '${host}' without an explicit O2ROUTER_ADMIN_PASSWORD." >&2
  exit 1
fi

demo_vk="sk-bf-o2router-${name}-demo"
if [ -n "${O2ROUTER_ADMIN_PASSWORD:-}" ]; then
  login_hint="admin with your O2ROUTER_ADMIN_PASSWORD"
else
  O2ROUTER_ADMIN_PASSWORD="$(random_secret)"
  login_hint="admin / ${O2ROUTER_ADMIN_PASSWORD}"
fi
key_hint="Demo VirtualKey: ${demo_vk}"
[ -n "${O2ROUTER_DEMO_VK:-}" ] && key_hint="Virtual key supplied by O2ROUTER_DEMO_VK"
export O2ROUTER_ADMIN_PASSWORD
export O2ROUTER_DEMO_VK="${O2ROUTER_DEMO_VK:-${demo_vk}}"
export O2ROUTER_MOCK_PROVIDER_KEY="${O2ROUTER_MOCK_PROVIDER_KEY:-sk-o2router-mock-upstream}"
export O2ROUTER_VALKEY_URL="${O2ROUTER_VALKEY_URL:-redis://127.0.0.1:6379/0}"
export O2ROUTER_VK_ENGINEERING="${O2ROUTER_VK_ENGINEERING:-${O2ROUTER_DEMO_VK}}"
export O2ROUTER_VK_DATA_SCIENCE="${O2ROUTER_VK_DATA_SCIENCE:-${O2ROUTER_DEMO_VK}}"
[ -n "${O2ROUTER_USAGE_TOKEN:-}" ] || O2ROUTER_USAGE_TOKEN="$(random_secret)"
[ -n "${O2ROUTER_BILLING_TOKEN:-}" ] || O2ROUTER_BILLING_TOKEN="$(random_secret)"
[ -n "${O2ROUTER_WEBHOOK_TOKEN:-}" ] || O2ROUTER_WEBHOOK_TOKEN="$(random_secret)"
[ -n "${O2ROUTER_OIDC_CLIENT_SECRET:-}" ] || O2ROUTER_OIDC_CLIENT_SECRET="$(random_secret)"
[ -n "${O2ROUTER_COOKIE_SECRET:-}" ] || O2ROUTER_COOKIE_SECRET="$(random_secret)"
[ -n "${O2ROUTER_ENCRYPTION_KEY:-}" ] || O2ROUTER_ENCRYPTION_KEY="$(random_secret)"
export O2ROUTER_USAGE_TOKEN O2ROUTER_BILLING_TOKEN O2ROUTER_WEBHOOK_TOKEN
export O2ROUTER_OIDC_CLIENT_SECRET O2ROUTER_COOKIE_SECRET O2ROUTER_ENCRYPTION_KEY
export O2ROUTER_PG_HOST="${O2ROUTER_PG_HOST:-127.0.0.1}"
export O2ROUTER_PG_PORT="${O2ROUTER_PG_PORT:-5432}"
export O2ROUTER_PG_USER="${O2ROUTER_PG_USER:-o2router}"
export O2ROUTER_PG_PASSWORD="${O2ROUTER_PG_PASSWORD:-o2router}"
export O2ROUTER_PG_DB="${O2ROUTER_PG_DB:-o2router}"
export O2ROUTER_PG_SSLMODE="${O2ROUTER_PG_SSLMODE:-disable}"

mkdir -p "${repo_root}/.tmp"
cd "${repo_root}"

if [ "${with_ui}" = true ] && [ ! -f cmd/o2router-ui/ui/index.html ]; then
  echo "[profile:${name}] Building the dashboard bundle..."
  node dashboard/web/build.mjs
fi
# Go builds are incremental, so rebuilding every run never serves a stale binary.
echo "[profile:${name}] Building binaries..."
CGO_ENABLED=1 go build -trimpath -o .tmp/o2router ./cmd/o2router
if [ "${with_ui}" = true ]; then
  CGO_ENABLED=0 go build -trimpath -o .tmp/o2router-ui ./cmd/o2router-ui
fi
go build -o .tmp/mock-upstream ./dev/mock-upstream
go build -o .tmp/devcopy ./profiles/devcopy/cmd

# Profiles stay as deployed. Only these copies under .tmp/ change: profiles write
# under /app/data, the container APP_DIR, which locally is run_dir, and
# .tmp/devcopy lets loopback clients in and turns off dashboard sign-on.
run_dir="${repo_root}/.tmp/profile-${name}"
mkdir -p "${run_dir}"
echo "[profile:${name}] Patching the local copy of o2router.yaml:"
sed "s#/app/data#${run_dir}#g" "${src_dir}/o2router.yaml" | .tmp/devcopy gateway > "${run_dir}/o2router.yaml"
if [ "${with_ui}" = true ]; then
  echo "[profile:${name}] Patching the local copy of o2router-ui.yaml:"
  .tmp/devcopy dashboard < "${src_dir}/o2router-ui.yaml" > "${run_dir}/o2router-ui.yaml"
fi
echo '{}' > "${run_dir}/pricing.json"

# Add Tailscale origins only when the user explicitly binds all interfaces.
ts_ip=""
ts_dns=""
if [ "${host}" = 0.0.0.0 ] && command -v tailscale >/dev/null 2>&1; then
  ts_ip="$(tailscale ip -4 2>/dev/null | head -n 1 || true)"
  ts_dns="$(tailscale status --json 2>/dev/null | python3 -c 'import json,sys; print((json.load(sys.stdin).get("Self",{}).get("DNSName") or "").rstrip("."))' 2>/dev/null || true)"
fi

python3 - "${src_dir}/config.json" "${run_dir}/config.json" "${run_dir}" "${mock_port}" "${port}" "${ts_ip}" "${ts_dns}" <<'PY'
import json, pathlib, sys

src, dst, app_dir, mock_port, port = sys.argv[1:6]
raw = pathlib.Path(src).read_text()
raw = raw.replace("__APP_DIR__", app_dir).replace("__MOCK_PORT__", mock_port)
cfg = json.loads(raw)

origins = list(cfg.get("client", {}).get("allowed_origins", []))
for host in ("localhost", "127.0.0.1", *sys.argv[6:]):
    base = f"http://{host}:{port}"
    if host and base not in origins:
        origins.append(base)

cfg.setdefault("client", {})["allowed_origins"] = origins
pathlib.Path(dst).write_text(json.dumps(cfg, indent=2) + "\n")
PY

# Plain strings, not arrays: macOS ships bash 3.2, where an empty array is
# unbound under set -u.
pids=""
cleanup() {
  for pid in ${pids}; do
    kill "${pid}" 2>/dev/null || true
  done
  for pid in ${pids}; do
    wait "${pid}" 2>/dev/null || true
  done
}
trap cleanup EXIT INT TERM

if ! curl -sf "http://127.0.0.1:${mock_port}/v1/models" >/dev/null 2>&1; then
  ADDR="127.0.0.1:${mock_port}" .tmp/mock-upstream >/dev/null 2>&1 &
  pids="${pids} $!"
  for _ in $(seq 1 40); do
    if curl -sf "http://127.0.0.1:${mock_port}/v1/models" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
fi

# The dashboard reaches the admin listener on loopback, whatever the profile binds
# and even when the profile leaves admin_api off.
admin_flag=""
[ "${with_ui}" = true ] && admin_flag="-admin-listen ${admin_listen}"
# shellcheck disable=SC2086 # admin_flag is empty or one flag and its value.
.tmp/o2router \
  -app-dir "${run_dir}" \
  -o2router-config "${run_dir}/o2router.yaml" \
  -host "${host}" \
  -port "${port}" \
  ${admin_flag} \
  -log-level "${log_level}" &
o2router_pid=$!
pids="${pids} ${o2router_pid}"

ui_pid=""
if [ "${with_ui}" = true ]; then
  .tmp/o2router-ui \
    -config "${run_dir}/o2router-ui.yaml" \
    -listen "${host}:${ui_port}" \
    -api-url "http://${admin_listen}" \
    -log-level "${log_level}" &
  ui_pid=$!
  pids="${pids} ${ui_pid}"
fi

echo ""
echo "=== O2 Router profile: ${name} ==="
echo "Inference API:   http://localhost:${port}/v1"
[ -n "${ts_ip}" ] && echo "                 http://${ts_ip}:${port}/v1"
[ -n "${ts_dns}" ] && echo "                 http://${ts_dns}:${port}/v1"
if [ "${with_ui}" = true ]; then
  echo "Dashboard:       http://localhost:${ui_port}/"
  [ -n "${ts_ip}" ] && echo "                 http://${ts_ip}:${ui_port}/"
  [ -n "${ts_dns}" ] && echo "                 http://${ts_dns}:${ui_port}/"
  echo "Admin API:       http://${admin_listen}/api"
  echo "Dashboard login: ${login_hint}"
fi
echo "${key_hint}"
echo "Mock Upstream:   http://127.0.0.1:${mock_port}"
echo "========================================"
echo ""

# Stop everything as soon as a server exits (bash 3.2 has no wait -n).
while kill -0 "${o2router_pid}" 2>/dev/null; do
  if [ -n "${ui_pid}" ] && ! kill -0 "${ui_pid}" 2>/dev/null; then
    break
  fi
  sleep 1
done
