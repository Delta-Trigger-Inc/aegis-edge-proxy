"""Generate a bounded HTTPS companion config; never expose an arbitrary upstream."""

import argparse
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit


def hostname(value):
    if (
        len(value) > 253
        or value != value.lower()
        or "." not in value
        or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in value.split(".")
        )
    ):
        raise ValueError("A canonical DNS hostname is required")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("A DNS hostname, not an IP literal, is required")


def origin(value):
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.port not in {None, 443}
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("An HTTPS origin without credentials, path or query is required")
    return "https://" + hostname(parsed.hostname or "")


def configuration(*, public_host, edge_origin, cloud_origin, tenant_id):
    public_host = hostname(public_host)
    edge_origin, cloud_origin = origin(edge_origin), origin(cloud_origin)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", tenant_id):
        raise ValueError("Invalid tenant identifier")
    edge_host, cloud_host = urlsplit(edge_origin).hostname, urlsplit(cloud_origin).hostname
    return f"""{{
    admin off
    persist_config off
    https_port 8443
    auto_https disable_redirects
    log {{
        format filter {{
            wrap json
            fields {{
                request>uri delete
                request>headers delete
            }}
        }}
    }}
    servers {{
        protocols h1 h2
        max_header_size 16KB
        timeouts {{
            read_header 5s
            read_body 10s
            write 30s
            idle 30s
        }}
    }}
}}

http://127.0.0.1:8088 {{
    respond /health "ok" 200
}}

https://{public_host} {{
    tls {{
        issuer acme {{
            disable_http_challenge
        }}
    }}
    header {{
        -Server
        X-Content-Type-Options nosniff
        Referrer-Policy no-referrer
        X-Frame-Options DENY
        Strict-Transport-Security "max-age=31536000"
    }}
    request_body {{
        max_size 64KB
    }}
    @read {{
        method GET HEAD
        path_regexp read ^/(public/health|c/[a-f0-9]{{64}}|u/[A-Za-z0-9_-]{{43,64}})$
    }}
    @unsubscribe {{
        method POST
        path_regexp unsubscribe ^/u/[A-Za-z0-9_-]{{43,64}}$
    }}
    @asset {{
        method GET HEAD
        path_regexp asset ^/assets/(asset_[a-f0-9]{{32}})$
    }}
    handle @read {{
        header Cache-Control "no-store, max-age=0"
        reverse_proxy {edge_origin} {{
            header_up Host {edge_host}
            header_up -Cookie
            header_up -Authorization
            header_down -Set-Cookie
            transport http {{
                dial_timeout 5s
                response_header_timeout 10s
            }}
        }}
    }}
    handle @unsubscribe {{
        header Cache-Control "no-store, max-age=0"
        reverse_proxy {edge_origin} {{
            header_up Host {edge_host}
            header_up -Cookie
            header_up -Authorization
            header_down -Set-Cookie
            transport http {{
                dial_timeout 5s
                response_header_timeout 10s
            }}
        }}
    }}
    handle @asset {{
        rewrite * /shared/assets/{tenant_id}/{{re.asset.1}}
        reverse_proxy {cloud_origin} {{
            header_up Host {cloud_host}
            header_up -Cookie
            header_up -Authorization
            header_down -Set-Cookie
            transport http {{
                dial_timeout 5s
                response_header_timeout 10s
            }}
        }}
    }}
    handle {{
        respond "Not found" 404
    }}
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-host", required=True)
    parser.add_argument("--edge-origin", required=True)
    parser.add_argument("--cloud-origin", required=True)
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rendered = configuration(**{k: v for k, v in vars(args).items() if k != "output"})
    with args.output.open("x") as stream:
        stream.write(rendered)


if __name__ == "__main__":
    main()
