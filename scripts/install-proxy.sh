#!/usr/bin/env bash
# Zero-knowledge one-step installer for an AEGIS Edge Proxy server.
# Deploys Outbound Proxy (mTLS 5443), Inbound Bounce Receiver (25),
# Branded Public Web Companion (443), and locks down UFW firewall rules.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

EDGE_URL=""
ADOPTION_TOKEN=""
SENDING_DOMAIN=""
EHLO_HOSTNAME=""
PUBLIC_HOST=""
SOURCE_IP=""
PROXY_PORT="5443"
INSTALL_DIR="/opt/aegis-proxy"
CA_CERT=""
SKIP_FIREWALL="0"
SKIP_DOCKER="0"

usage() {
  cat <<'EOF'
Usage: sudo ./scripts/install-proxy.sh [options]

Options:
  --edge-url URL       HTTPS URL of the customer Edge client (prompted if omitted)
  --token TOKEN        One-time or batch adoption token from Cloud (prompted if omitted)
  --domain DOMAIN      Sending domain for this proxy IP (prompted if omitted)
  --ehlo HOST          Optional EHLO / MX hostname (defaults to mail.<domain>)
  --public-host HOST   Optional HTTPS web companion hostname (defaults to mail.<domain>)
  --source-ip IPv4     Optional global IPv4 address (auto-detected if omitted)
  --proxy-port PORT    Outbound proxy mTLS port (default: 5443)
  --install-dir DIR    Target directory on this host (default: /opt/aegis-proxy)
  --ca-cert PATH       Optional custom CA bundle for private Edge TLS verification
  --skip-firewall      Do not modify UFW firewall rules
  --skip-docker        Generate config only; do not build or start Docker containers
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --edge-url) EDGE_URL="$2"; shift 2 ;;
    --token) ADOPTION_TOKEN="$2"; shift 2 ;;
    --domain) SENDING_DOMAIN="$2"; shift 2 ;;
    --ehlo) EHLO_HOSTNAME="$2"; shift 2 ;;
    --public-host) PUBLIC_HOST="$2"; shift 2 ;;
    --source-ip) SOURCE_IP="$2"; shift 2 ;;
    --proxy-port) PROXY_PORT="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --ca-cert) CA_CERT="$2"; shift 2 ;;
    --skip-firewall) SKIP_FIREWALL="1"; shift ;;
    --skip-docker) SKIP_DOCKER="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "${SKIP_DOCKER}" != "1" || "${SKIP_FIREWALL}" != "1" ]]; then
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Run this installer as root (sudo)." >&2
    exit 1
  fi
fi

if [[ -z "${EDGE_URL}" ]]; then
  read -r -p "Edge client HTTPS URL (e.g. https://edge.yourdomain.com): " EDGE_URL
fi
if [[ -z "${ADOPTION_TOKEN}" ]]; then
  read -r -s -p "Adoption token: " ADOPTION_TOKEN
  echo
fi
if [[ -z "${SENDING_DOMAIN}" ]]; then
  read -r -p "Sending domain (e.g. example.com): " SENDING_DOMAIN
fi

if [[ -z "${EDGE_URL}" || -z "${ADOPTION_TOKEN}" || -z "${SENDING_DOMAIN}" ]]; then
  echo "Edge URL, adoption token, and sending domain are all required." >&2
  exit 1
fi

install_packages_if_needed() {
  if ! command -v docker >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
    if command -v apt-get >/dev/null 2>&1; then
      export DEBIAN_FRONTEND=noninteractive
      apt-get update -qq
      apt-get install -y -qq docker.io docker-compose-v2 python3 python3-cryptography ufw >/dev/null
      systemctl enable --now docker >/dev/null 2>&1 || true
    else
      echo "Install Docker, Docker Compose v2, Python 3, and cryptography first." >&2
      exit 1
    fi
  fi
}

if [[ "${SKIP_DOCKER}" != "1" ]]; then
  install_packages_if_needed
  echo "[1/5] Building immutable local proxy, inbound, and public-web images..."
  BUILD_REV="$(git -C "${REPO_DIR}" rev-parse HEAD 2>/dev/null || echo adopt)"
  docker build --build-arg SOURCE_REVISION="${BUILD_REV}" -t aegis-edge-proxy:adopt "${REPO_DIR}" >/dev/null
  docker build --build-arg AEGIS_INBOUND_REVISION="${BUILD_REV}" -f "${REPO_DIR}/inbound/Dockerfile" -t aegis-edge-inbound:adopt "${REPO_DIR}" >/dev/null
  docker build --build-arg SOURCE_REVISION="${BUILD_REV}" -f "${REPO_DIR}/public_web/Dockerfile" -t aegis-edge-public-web:adopt "${REPO_DIR}" >/dev/null

  PROXY_IMAGE="$(docker image inspect -f '{{.Id}}' aegis-edge-proxy:adopt)"
  INBOUND_IMAGE="$(docker image inspect -f '{{.Id}}' aegis-edge-inbound:adopt)"
  PUBLIC_IMAGE="$(docker image inspect -f '{{.Id}}' aegis-edge-public-web:adopt)"
fi

ADOPT_ARGS=(
  adopt
  --edge-url "${EDGE_URL}"
  --token "${ADOPTION_TOKEN}"
  --domain "${SENDING_DOMAIN}"
  --proxy-port "${PROXY_PORT}"
  --output "${INSTALL_DIR}"
)
[[ -n "${EHLO_HOSTNAME}" ]] && ADOPT_ARGS+=(--ehlo "${EHLO_HOSTNAME}")
[[ -n "${PUBLIC_HOST}" ]] && ADOPT_ARGS+=(--public-host "${PUBLIC_HOST}")
[[ -n "${SOURCE_IP}" ]] && ADOPT_ARGS+=(--source-ip "${SOURCE_IP}")
[[ -n "${CA_CERT}" ]] && ADOPT_ARGS+=(--ca-cert "${CA_CERT}")

echo "[2/5] Enrolling with Edge over HTTPS and generating local keypairs..."
if python3 -c "import cryptography" >/dev/null 2>&1; then
  PYTHONPATH="${REPO_DIR}" python3 "${REPO_DIR}/scripts/adopt.py" "${ADOPT_ARGS[@]}"
else
  docker run --rm --network host \
    -v "${INSTALL_DIR}:${INSTALL_DIR}" \
    -e "AEGIS_PROXY_SOURCE_IP=${SOURCE_IP}" \
    --entrypoint python3 \
    "${PROXY_IMAGE}" /app/adopt.py "${ADOPT_ARGS[@]}"
fi

STATE_FILE="${INSTALL_DIR}/state.json"
ENDPOINT_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["endpoint_id"])' "${STATE_FILE}")"
EDGE_PUBLIC_IP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["edge_public_ip"])' "${STATE_FILE}")"
PROXY_SOURCE_IP="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_ip"])' "${STATE_FILE}")"
RENEWAL_SSH_PUB="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("renewal_ssh_public_key") or "")' "${STATE_FILE}")"

PROXY_LIVE_DIR="${INSTALL_DIR}/${ENDPOINT_ID}/proxy"
mkdir -p "${PROXY_LIVE_DIR}"
cp -a "${INSTALL_DIR}/bundle/." "${PROXY_LIVE_DIR}/"
chmod 700 "${PROXY_LIVE_DIR}"
chmod 600 "${PROXY_LIVE_DIR}"/*
if [[ "$(id -u)" -eq 0 ]]; then
  chown -R 10001:10001 "${PROXY_LIVE_DIR}"
fi

if [[ -n "${RENEWAL_SSH_PUB}" ]]; then
  echo "[3/5] Installing Edge SMTP certificate renewal agent and SSH public key..."
  install -d -m 755 -o root -g root /usr/local/libexec/aegis-proxy
  install -m 755 -o root -g root "${REPO_DIR}/scripts/renewal_agent.py" /usr/local/libexec/aegis-proxy/renewal_agent.py
  mkdir -p /root/.ssh
  chmod 700 /root/.ssh
  touch /root/.ssh/authorized_keys
  chmod 600 /root/.ssh/authorized_keys
  tmp_ak="$(mktemp /root/.ssh/.authorized_keys.XXXXXX)"
  grep -Fv "${RENEWAL_SSH_PUB}" /root/.ssh/authorized_keys > "${tmp_ak}" || true
  printf 'from="%s/32",command="/usr/bin/python3 /usr/local/libexec/aegis-proxy/renewal_agent.py --endpoint %s",restrict %s\n' "${EDGE_PUBLIC_IP}" "${ENDPOINT_ID}" "${RENEWAL_SSH_PUB}" >> "${tmp_ak}"
  chmod 600 "${tmp_ak}"
  mv "${tmp_ak}" /root/.ssh/authorized_keys
else
  echo "[3/5] No Edge renewal SSH public key supplied (configure later if enabling automated renewal)."
fi

if [[ "${SKIP_FIREWALL}" != "1" ]] && command -v ufw >/dev/null 2>&1; then
  echo "[4/5] Applying firewall rules (port ${PROXY_PORT} restricted to Edge ${EDGE_PUBLIC_IP})..."
  ufw allow 22/tcp >/dev/null || true
  ufw allow 25/tcp >/dev/null
  ufw allow 443/tcp >/dev/null
  ufw allow from "${EDGE_PUBLIC_IP}/32" to any port "${PROXY_PORT}" proto tcp >/dev/null
  ufw --force enable >/dev/null || true
else
  echo "[4/5] Skipping firewall changes."
fi

if [[ "${SKIP_DOCKER}" != "1" ]]; then
  echo "[5/5] Starting outbound proxy, inbound bounce receiver, and public web companion..."
  cat > "${INSTALL_DIR}/.env" <<EOF
AEGIS_PROXY_CONTAINER=aegis-${ENDPOINT_ID}
AEGIS_PROXY_IMAGE=${PROXY_IMAGE}
AEGIS_PROXY_BUNDLE=${PROXY_LIVE_DIR}
AEGIS_INBOUND_IMAGE=${INBOUND_IMAGE}
AEGIS_INBOUND_CONFIG=${INSTALL_DIR}/inbound/config.json
AEGIS_PUBLIC_IMAGE=${PUBLIC_IMAGE}
AEGIS_PUBLIC_BIND_IP=${PROXY_SOURCE_IP}
AEGIS_PUBLIC_CONFIG=${INSTALL_DIR}/public-web/Caddyfile
EOF
  chmod 600 "${INSTALL_DIR}/.env"

  docker compose -p aegis-proxy --env-file "${INSTALL_DIR}/.env" -f "${REPO_DIR}/compose.yaml" up -d
  docker compose -p aegis-inbound --env-file "${INSTALL_DIR}/.env" -f "${REPO_DIR}/inbound/compose.yaml" up -d
  docker compose -p aegis-public-web --env-file "${INSTALL_DIR}/.env" -f "${REPO_DIR}/public_web/compose.yaml" up -d

  READY_ARGS=(notify-ready --state "${STATE_FILE}" --token "${ADOPTION_TOKEN}")
  [[ -n "${CA_CERT}" ]] && READY_ARGS+=(--ca-cert "${CA_CERT}")
  if python3 -c "import cryptography" >/dev/null 2>&1; then
    PYTHONPATH="${REPO_DIR}" python3 "${REPO_DIR}/scripts/adopt.py" "${READY_ARGS[@]}" >/dev/null
  else
    docker run --rm --network host \
      -v "${INSTALL_DIR}:${INSTALL_DIR}:ro" \
      --entrypoint python3 \
      "${PROXY_IMAGE}" /app/adopt.py "${READY_ARGS[@]}" >/dev/null
  fi
else
  echo "[5/5] Skipping Docker startup (--skip-docker)."
fi

echo
echo "Proxy adoption staged successfully. Add the DNS records above to complete Edge verification:"
cat "${INSTALL_DIR}/dns-records.txt"
