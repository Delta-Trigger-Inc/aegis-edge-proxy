"""Optional narrow bridge NAT repair for hosts with ineffective Docker nft NAT.

Run only after diagnosing this host issue. Owns three legacy POSTROUTING rules
for one verified public-web container's current private IP, never host policy.
"""

import argparse
import ipaddress
import json
import re
import shlex
import subprocess

TITLE = "AEGIS sender-domain HTTPS companion"
PORTS = (("udp", "53"), ("tcp", "53"), ("tcp", "443"))


def container_name(value):
    if not re.fullmatch(r"aegis-public-[a-z0-9][a-z0-9-]{0,99}", value):
        raise ValueError("A named AEGIS public companion is required")
    return value


def private_address(record):
    if (
        record["Config"].get("Labels", {}).get("org.opencontainers.image.title") != TITLE
        or record["HostConfig"]["NetworkMode"] != "bridge"
        or not record["State"]["Running"]
    ):
        raise ValueError("Expected a running public companion on the default bridge")
    networks = record["NetworkSettings"]["Networks"]
    if set(networks) != {"bridge"}:
        raise ValueError("Expected exactly one bridge interface")
    address = ipaddress.ip_address(networks["bridge"]["IPAddress"])
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    if address.version != 4 or not any(address in ipaddress.ip_network(n) for n in ranges):
        raise ValueError("An RFC 1918 container IPv4 address is required")
    return str(address)


def owned_rules(output, comment):
    for line in output.splitlines():
        parts = shlex.split(line)
        if parts[:2] == ["-A", "POSTROUTING"] and "--comment" in parts:
            index = parts.index("--comment")
            if index + 1 < len(parts) and parts[index + 1] == comment:
                yield parts


def apply(container, *, remove=False, run=subprocess.run):
    container = container_name(container)
    comment = "aegis-public-egress-" + container
    prefix = ["iptables-legacy", "-w", "5", "-t", "nat"]
    address = None
    if not remove:
        record = json.loads(run(
            ["docker", "inspect", container], check=True, capture_output=True, text=True
        ).stdout)[0]
        address = private_address(record)
    existing = run(
        prefix + ["-S", "POSTROUTING"], check=True, capture_output=True, text=True
    ).stdout
    for rule in owned_rules(existing, comment):
        source = ""
        if "-s" in rule:
            source_index = rule.index("-s")
            if source_index + 1 < len(rule):
                source = rule[source_index + 1]
        if remove or source != address + "/32":
            run(prefix + ["-D", *rule[1:]], check=True, capture_output=True, text=True)
    if not remove:
        for protocol, port in PORTS:
            rule = [
                "POSTROUTING", "-s", address + "/32", "-p", protocol,
                "--dport", port, "-m", "comment", "--comment", comment,
                "-j", "MASQUERADE",
            ]
            result = run(prefix + ["-C", *rule], capture_output=True, text=True)
            if result.returncode == 1:
                run(prefix + ["-A", *rule], check=True, capture_output=True, text=True)
            elif result.returncode:
                raise RuntimeError("Unable to inspect legacy NAT rule")
    return {"container": container, "source_ip": address, "removed": remove}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", required=True)
    parser.add_argument("--remove", action="store_true")
    args = parser.parse_args()
    print(json.dumps(apply(args.container, remove=args.remove)))


if __name__ == "__main__":
    main()
