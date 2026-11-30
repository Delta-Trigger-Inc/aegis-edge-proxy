# Sender-domain HTTPS companion

This optional service runs alongside the SMTP egress proxy and inbound receiver.
A sender-domain hostname resolves directly to that server's sending IP. Its TLS
listener reverse-proxies only clicks, unsubscribe requests and hosted images.
Recipient storage, suppression, click attribution and Cloud reporting stay on
Edge. Public requests never reach Edge management routes.

## Configuration and installation

Use an owned DNS-only hostname under the sending domain. Existing mail hostnames
can be reused without changing MX or PTR records. Check that host TCP 443 is free
and that A/AAAA records resolve only to the intended sending IP. Existing port 80
listeners are preserved: Caddy uses TLS-ALPN-01 on 443 for issuance and automatic
renewal. Certificate/account state must retain its persistent volumes.

Generate a configuration with fixed HTTPS upstreams and one tenant:

```sh
python3 public_web/configure.py \
  --public-host mail.example.test \
  --edge-origin https://edge.example.test \
  --cloud-origin https://cloud.example.test \
  --tenant-id tenant-example \
  --output /private/path/Caddyfile
```

Build `public_web/Dockerfile`, verify its image revision/architecture, and set
`AEGIS_PUBLIC_IMAGE` to the immutable local image ID, `AEGIS_PUBLIC_CONFIG` to the
absolute generated configuration path, and `AEGIS_PUBLIC_BIND_IP` to the sending
IP. Run `docker compose -f public_web/compose.yaml up -d` in a separate project.
The companion runs as UID 10001 with all capabilities removed. Only its TLS port
is published; the loopback health listener tests the local process, while the
activation probe below independently verifies public DNS, TLS and the Edge path.

Before activation, verify `/public/health`, the correct tenant's image bytes,
and 404 for management/unknown paths. Never test a real recipient's unsubscribe
POST without a request to unsubscribe them. Synthetic integration tests cover
POST behavior. Record old service/image state before adding the companion and
confirm the existing SMTP/receiver services remain unchanged afterward.

On Edge, authenticated `GET /edge/v1/sender-public-origins` reads the version and
bindings. `PUT` with `endpoint_id`, `sending_domain`, `base_url`, and
`expected_version` verifies the hostname matches a configured sender, DNS matches
its public sending IP, and verified HTTPS returns this Edge's signed nonce.
A failed probe leaves configuration unchanged. The same implementation is
available to a database-owning operator through `SenderPublicOrigins`.

## Routing and compatibility

- `GET`/`HEAD /c/<token>` forwards to Edge, preserving the final offer redirect and
  browser headers used for click classification.
- `GET /u/<token>` shows the existing confirmation page. `POST` forwards its body
  directly to Edge; no client-visible redirect, login, cookie or authorization is
  needed. Tracking and unsubscribe responses are not cached.
- `GET`/`HEAD /assets/<asset_id>` maps only to this tenant's Cloud-hosted asset
  route. Cloud's immutable browser-cache headers are preserved. This is not an
  arbitrary image-fetch service and does not cache recipient events.
- Upstream TLS certificates are verified. Browser cookies/authorization and
  upstream Set-Cookie headers are removed. Access logging is off and diagnostic
  request URLs/headers are redacted.

Edge selects the verified origin while preparing a message, rewrites its own
Cloud-hosted images, and freezes the result before DKIM. Other image sources
must first be imported as hosted assets. Retries of a frozen message preserve
its original URLs. Existing Edge URLs remain live for previously sent mail.
Keep every published hostname operational for the lifetime of its sent links;
removing a binding must never mean deleting the old gateway or DNS immediately.

For rollback, first return new preparations to the previous Edge release/config
while retaining all gateways used by sent messages. SMTP proxy and inbound
receiver images, queues, routing and credentials are independent and unchanged.

## Verification

```sh
python -m pytest tests inbound/tests public_web/tests -q
docker build -f public_web/Dockerfile -t aegis-public-web:test .
python public_web/tests/container_verify.py aegis-public-web:test
```

The runtime test uses synthetic certificates and host-loopback upstreams. It
checks real TLS, confirmation GET versus unsubscribe POST, request-body and
header handling, click redirects, tenant-bound image routing and denied paths.
No provider/recipient endpoint is contacted. Both architectures run it in CI.

## Hosts with ineffective Docker bridge NAT

On some legacy DT13 hosts, Docker's nft POSTROUTING rule exists but does not
translate bridge egress. The symptom is DNS/HTTPS timeout from the new container
while host networking and inbound port mapping work. Confirm this condition
before using `legacy_egress.py`; ordinary hosts do not need it.

Run the helper as root with `--container aegis-public-<endpoint>`. It verifies the
running companion's image title and single default-bridge interface, then adds
only source-/32 legacy MASQUERADE rules for UDP/TCP 53 and TCP 443. Its unique
comment identifies owned rules; rerunning reconciles a changed container address
without modifying unrelated rules or host policies. `--remove` removes only its
owned rules and works after the container has been removed.

Keep a root-only firewall snapshot before first application. Install the exact
reviewed helper under `/opt/aegis-public-web/legacy_egress.py`, and run it from a
oneshot systemd service after/with `docker.service` and `network-online.target`,
using `RemainAfterExit=yes`, `Restart=on-failure`, `RestartSec=5` and a bounded
startup retry limit. Use the same command with `--remove` for `ExecStop` and
`PartOf=docker.service` so Docker restarts recheck the container's current IP.
After replacing this standalone container, restart its egress unit explicitly.
Record the helper revision, container IP, owned rules and public HTTPS result.
The helper adds no SMTP egress permission and never changes the existing
host-networked mail containers.
