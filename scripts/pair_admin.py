"""Private bundle operations for the Edge-owned renewal companion.

Run with the complete bundle mounted only for inspection/issuance, or with only
edge/ and metadata.json mounted for authentication. Outputs contain no secrets.
"""

import argparse
import json
from pathlib import Path
from types import SimpleNamespace

from renew_pair import renew, validate_bundle

from proxy_runtime import _native_open


def authenticate(root):
    metadata = json.loads((root / "metadata.json").read_text())
    edge = root / "edge"
    args = SimpleNamespace(
        proxy_host=metadata["proxy_host"],
        proxy_port=metadata["proxy_port"],
        edge_id=metadata["edge_id"],
        proxy_id=metadata["proxy_id"],
        endpoint_id=metadata["endpoint_id"],
        configuration_version=str(metadata["endpoint_configuration_version"]),
        connect_timeout=3,
        header_timeout=3,
        ca_file=str(edge / "ca.pem"),
        client_cert=str(edge / "client.pem"),
        client_key=str(edge / "client.key"),
        edge_signing_key=str(edge / "edge-signing.key"),
        proxy_signing_public_key=str(edge / "proxy-signing-public.pem"),
        proxy_server_name=metadata["tls_server_name"],
        no_client_cert=False,
        channel_binding_mismatch=False,
    )
    connection, response = _native_open(args, destination="0.0.0.0", destination_port=0)
    connection.close()
    if response["status"] != "rejected" or response["reason"] != "destination_port_not_allowed":
        raise ValueError("authentication_not_verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["inspect", "renew", "authenticate"])
    parser.add_argument("--bundle", required=True)
    parser.add_argument("--output")
    args = parser.parse_args()
    root = Path(args.bundle)
    if args.action == "inspect":
        print(json.dumps({"expires_at": validate_bundle(root).isoformat()}))
    elif args.action == "renew":
        if not args.output:
            raise ValueError("output_required")
        renew(root, args.output)
        print('{"staged":true}')
    else:
        authenticate(root)
        print('{"authenticated":true,"smtp_connections":0}')


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print('{"error":"pair_operation_failed"}')
        raise SystemExit(1) from None
