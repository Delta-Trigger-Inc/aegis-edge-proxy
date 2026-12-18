# AEGIS Edge Proxy 2.0.0-rc.1

Authenticated, source-bound SMTP egress for AEGIS Edge/Postfix. This source candidate requires challenge-capable Edge clients. The
[1.0.0 binary release](https://github.com/Delta-Trigger-Inc/aegis-edge-proxy/releases/tag/v1.0.0)
and TEST-RESULTS.json cover the older timestamp protocol.
See [installation](INSTALL.md), [operations](OPERATIONS.md) and the separately
packaged [inbound receiver](inbound/README.md).

## Quick start: add a sending server (auto-adoption)

1. In AEGIS Cloud open **Configuration → Sending pools → Add sending servers**, choose the
   target pool and Stage 1 warmup settings, then **Generate adoption token**. Cloud stores only
   the token's SHA-256; copy the plaintext token when it is shown.
2. On a fresh Ubuntu/Debian VPS with a public IPv4 address:

   ```sh
   git clone https://github.com/Delta-Trigger-Inc/aegis-edge-proxy.git
   cd aegis-edge-proxy
   sudo ./scripts/install-proxy.sh \
     --edge-url "https://edge.yourdomain.com" \
     --token "aegis_adopt_..." \
     --domain "yourdomain.com"
   ```

   Omit any flag to be prompted. The installer generates keys locally, enrolls over HTTPS, starts
   the outbound proxy, inbound bounce receiver and branded HTTPS companion, and opens only
   `22` (kept), `25`, `443`, and `5443` restricted to your Edge host.
3. Publish the printed DNS records (A, PTR, SPF, DKIM, DMARC, MX). Edge verifies mTLS, DNS,
   HTTPS and bounce return, starts Stage 1 warmup and adds the server to the pool automatically.

Details and options: [INSTALL.md](INSTALL.md#one-step-zero-knowledge-auto-adoption).

## Upgrade order and authentication

Deploy the compatible Cloud reader, Edge application, Postfix connector and Edge
renewal tool image first. Those clients support both generations. Then replace
one outbound proxy at a time. Keep the mounted pair and policy unchanged. Verify
each server with the authenticated port-zero check before proceeding. For rollback,
restore the remote proxies before downgrading any clients.

On the wire, the server requires `aegis-egress-v2` negotiated in TLS 1.3 ALPN.
After the peer certificate pin matches, the server signs a random 256-bit challenge
for that connection. Edge verifies the signature, proxy identity and connection
binding and signs its destination and scope with that challenge. The server
accepts one response under the original monotonic handshake deadline. The
signed result covers the digest of that exact request. Duplicate request IDs
are also rejected for 30 seconds using a bounded local monotonic cache.

A proxy timestamp in a v2 reply is advisory. Certificate validation still
requires an accurate clock. On authenticated legacy connections without ALPN
the clients retain the original v1 timestamp checks. They never retry a failed
v2 exchange using v1. A v2 server refuses clients without v2.

## Transport

The proxy carries an opaque TCP stream to a literal destination IP on port 25.
Postfix on Edge owns MX lookup, EHLO, SMTP, STARTTLS, DKIM, queueing and retries.
The proxy never accepts a recipient list or queues mail. It has no direct-delivery
fallback. One process binds one assigned sending IP and one enrolled Edge endpoint.

Production controls include TLS 1.3 mutual authentication, exact client-certificate
pins paired with Ed25519 admission keys, channel-bound signed requests and replies,
strict identity/version checks, bounded replay state, source/peer/destination rules,
and rejection of private, local, transition and non-global destinations. A private
fixture mode requires an explicit CLI flag and is not used for deployment.

Unauthenticated and authenticated sessions share the same concurrency bound.
Handshake/header, connect, idle and total deadlines, byte caps, admission rate
limits, bounded buffers, a non-root distroless runtime, read-only mounts, capability
removal and rotated logs constrain resource use. Reload revokes active streams;
invalid configuration fails closed. Operators can drain or halt admissions.
Certificate renewal supports an overlap followed by explicit old-leaf revocation.

Default limits: 16 connections, 16 new connections/second, 5-second handshake and
connect deadlines, 60-second idle timeout, 600-second session lifetime, 64 MiB total
wire bytes per session, and 30-second shutdown drain. These are limits, not a
throughput or deliverability guarantee. SMTP should complete its response before
closing; this is not a general-purpose bidirectional TCP half-close service.

AEGIS Edge requires the hardened native connector and its normal Postfix, policy
and receiving companions. A running proxy does not grant campaign authority or
verify sending DNS, unsubscribe processing, bounce handling or inbox placement.
Each deployment still needs its own commissioning test.

No customer domains, credentials, private keys, recipient lists or Edge databases
are included in this repository or its release assets.

An optional [sender-domain HTTPS companion](public_web/README.md) serves branded
click, unsubscribe and hosted-image URLs on the sending IP. It is a separate
service with its own TLS certificates; SMTP egress behavior is unchanged.
