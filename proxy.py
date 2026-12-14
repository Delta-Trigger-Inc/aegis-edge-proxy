"""Production native egress proxy launcher."""

import argparse
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path

from server import Server
from server_config import VERSION, load

DEFAULT_CONFIG_PATH = "/run/aegis-proxy/config.json"
DEFAULT_HEALTH_FILE = "/run/aegis-health/health.json"
MAX_HEALTH_AGE_SECONDS = 30.0
MAX_CLOCK_BACKSTEP_SECONDS = 15.0


def resolve_health_file(config_path: str) -> Path:
    path = Path(config_path)
    if path.exists():
        data = json.loads(path.read_text())
        health_file = data.get("health_file")
        if not isinstance(health_file, str) or not health_file:
            raise ValueError("invalid_health_path")
        return Path(health_file)
    if config_path == DEFAULT_CONFIG_PATH:
        return Path(DEFAULT_HEALTH_FILE)
    raise FileNotFoundError(config_path)


def check_health(config_path: str, *, max_age: float = MAX_HEALTH_AGE_SECONDS) -> None:
    health_path = resolve_health_file(config_path)
    v = json.loads(health_path.read_text())
    age = time.time() - v["observed_at"]
    os.kill(v["pid"], 0)
    expiry = datetime.fromisoformat(v["certificate_expires_at"])
    if not (
        -MAX_CLOCK_BACKSTEP_SECONDS <= age <= max_age
        and v["state"] in {"active", "draining"}
        and v["reload_ok"]
        and expiry > datetime.now(UTC)
    ):
        raise SystemExit(1)


def main():
    p = argparse.ArgumentParser(description=f"AEGIS Edge Proxy {VERSION}")
    p.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    p.add_argument("--check", action="store_true")
    p.add_argument("--health", action="store_true")
    p.add_argument(
        "--allow-test-mode",
        action="store_true",
        help="explicit isolated-fixture configuration only",
    )
    a = p.parse_args()
    if a.health:
        check_health(a.config)
        return
    if a.check:
        cfg = load(a.config, allow_test=a.allow_test_mode)
        Server.signing_key(cfg)
        print("Configuration, TLS identity and private credentials valid.")
        return
    if os.geteuid() == 0:
        raise SystemExit("Run as a non-root user")
    Server(a.config, allow_test=a.allow_test_mode).serve()


if __name__ == "__main__":
    main()
