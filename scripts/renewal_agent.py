"""Root-owned forced-SSH-command helper, scoped to one installed proxy.

Accepts bounded JSON on stdin, never shell commands or paths. It may only replace
this proxy's leaf pair and client pins; all other policy/trust/signing files stay
unchanged. Install outside application mounts and authorize a dedicated SSH key.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

GENERATION_PATTERN = re.compile(r"generation-[a-f0-9]{24}")
RETAINED_GENERATIONS = 3


def run(args):
    return subprocess.run(args, capture_output=True, check=True, timeout=40).stdout


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_file(path, data):
    temporary = path.with_name(path.name + ".renewal-tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "wb") as stream:
        os.fchown(stream.fileno(), 0, 10001)
        os.fchmod(stream.fileno(), 0o640)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    _fsync_dir(path.parent)


def _secure_remove_file(path: Path) -> None:
    st = os.lstat(path)
    if stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size > 0:
        if not (st.st_mode & stat.S_IWUSR):
            os.chmod(path, st.st_mode | stat.S_IWUSR)
        fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        try:
            remaining = st.st_size
            chunk = b"\x00" * min(remaining, 65536)
            while remaining > 0:
                written = os.write(fd, chunk[:remaining])
                if written <= 0:
                    break
                remaining -= written
            os.fsync(fd)
        finally:
            os.close(fd)
    os.unlink(path)


def _secure_rmtree(path: Path) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError("prune_target_not_directory")
    if (st.st_mode & 0o700) != 0o700:
        os.chmod(path, st.st_mode | 0o700)
    with os.scandir(path) as entries:
        for entry in entries:
            entry_path = Path(entry.path)
            if entry.is_symlink():
                os.unlink(entry_path)
            elif entry.is_dir(follow_symlinks=False):
                _secure_rmtree(entry_path)
            else:
                _secure_remove_file(entry_path)
    os.rmdir(path)


def _prune_generations(
    root: Path,
    *,
    current_generation: str,
    retain: int = RETAINED_GENERATIONS,
) -> list[str]:
    if retain < 1:
        raise ValueError("retain_must_be_positive")
    candidates: list[tuple[int, str, Path]] = []
    with os.scandir(root) as entries:
        for entry in entries:
            if not GENERATION_PATTERN.fullmatch(entry.name):
                continue
            if entry.name == current_generation:
                continue
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            st = entry.stat(follow_symlinks=False)
            candidates.append((st.st_mtime_ns, entry.name, Path(entry.path)))
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    to_prune = candidates[retain - 1 :]
    pruned: list[str] = []
    for _, name, path in to_prune:
        _secure_rmtree(path)
        pruned.append(name)
    if pruned:
        _fsync_dir(root)
    return pruned


class Agent:
    def __init__(self, endpoint):
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}", endpoint):
            raise ValueError("endpoint_invalid")
        self.base = Path("/opt/aegis-proxy") / endpoint
        self.live = self.base / "proxy"
        self.container = "aegis-" + endpoint
        self.retained_generations = RETAINED_GENERATIONS

    def inspect(self):
        value = json.loads(run(["docker", "inspect", self.container]))[0]
        if not any(
            m["Source"] == str(self.live) and m["Destination"] == "/run/aegis-proxy"
            for m in value["Mounts"]
        ):
            raise ValueError("proxy_mount_mismatch")
        return value

    def health(self):
        return json.loads(
            run(
                [
                    "docker",
                    "exec",
                    self.container,
                    "/usr/bin/python3",
                    "-c",
                    "import json;print(json.dumps(json.load("
                    'open("/run/aegis-health/health.json"))))',
                ]
            )
        )

    def status(self):
        current, health = self.inspect(), self.health()
        return {
            "image": current["Image"],
            "container_id": current["Id"],
            "configuration_digest": digest(self.live / "config.json"),
            "server_digest": digest(self.live / "server.pem"),
            "active_connections": health["active_connections"],
            "state": health["state"],
            "reload_ok": health["reload_ok"],
            "loaded_configuration_digest": health["configuration_digest"],
            "certificate_expires_at": health["certificate_expires_at"],
        }

    def deploy(self, request):
        if set(request) != {"action", "generation", "before_digest", "files", "client_certificate"}:
            raise ValueError("request_fields_invalid")
        generation = request["generation"]
        if not GENERATION_PATTERN.fullmatch(generation):
            raise ValueError("generation_invalid")
        if not re.fullmatch(r"[a-f0-9]{64}", request["before_digest"]):
            raise ValueError("baseline_invalid")
        if set(request["files"]) != {"server.pem", "server.key", "config.json"}:
            raise ValueError("replacement_files_invalid")
        files = {
            name: base64.b64decode(value, validate=True) for name, value in request["files"].items()
        }
        candidate = json.loads(files["config.json"])
        current = json.loads((self.live / "config.json").read_text())
        if {k: v for k, v in candidate.items() if k != "authorized_clients"} != {
            k: v for k, v in current.items() if k != "authorized_clients"
        }:
            raise ValueError("policy_or_trust_change_forbidden")
        clients = candidate["authorized_clients"]
        if not 1 <= len(clients) <= 2 or any(
            set(c) != {"certificate_sha256", "signing_public_key"}
            or c["signing_public_key"] != current["authorized_clients"][0]["signing_public_key"]
            for c in clients
        ):
            raise ValueError("client_pin_change_invalid")
        root = self.base / "automatic-renewal"
        root.mkdir(mode=0o700, exist_ok=True)
        stage = root / generation
        if not stage.exists():
            if digest(self.live / "config.json") != request["before_digest"]:
                raise ValueError("live_baseline_changed")
            staging = root / (".staging-" + generation)
            if staging.exists():
                shutil.rmtree(staging)
            staging.mkdir(mode=0o700)
            shutil.copytree(self.live, staging / "before")
            (staging / "baseline").write_text(request["before_digest"])
            os.rename(staging, stage)
        if (stage / "baseline").read_text() != request["before_digest"]:
            raise ValueError("generation_baseline_changed")
        original = json.loads((stage / "before/config.json").read_text())
        desired = hashlib.sha256(files["config.json"]).hexdigest()
        # On a retry, disk may already contain either candidate phase. Its pins
        # must remain limited to the retained old pin and the requested new pin.
        old_pin = original["authorized_clients"][0]["certificate_sha256"]
        new_pin = clients[0]["certificate_sha256"]
        if any(
            c["certificate_sha256"] not in {old_pin, new_pin} for c in current["authorized_clients"]
        ):
            raise ValueError("live_pins_changed")
        if len(clients) == 2 and clients[1]["certificate_sha256"] != old_pin:
            raise ValueError("overlap_pin_invalid")
        target = stage / desired
        target.mkdir(mode=0o750, exist_ok=True)
        os.chown(target, 0, 10001)
        os.chmod(target, 0o750)
        for name in ("ca.pem", "proxy-signing.key", "edge-signing-public.pem"):
            atomic_file(target / name, (self.live / name).read_bytes())
        for name, data in files.items():
            atomic_file(target / name, data)
        atomic_file(
            target / "client.pem", base64.b64decode(request["client_certificate"], validate=True)
        )
        run(
            [
                "openssl",
                "verify",
                "-CAfile",
                str(target / "ca.pem"),
                "-purpose",
                "sslserver",
                str(target / "server.pem"),
            ]
        )
        run(
            [
                "openssl",
                "verify",
                "-CAfile",
                str(target / "ca.pem"),
                "-purpose",
                "sslclient",
                str(target / "client.pem"),
            ]
        )
        der = run(["openssl", "x509", "-in", str(target / "client.pem"), "-outform", "DER"])
        if hashlib.sha256(der).hexdigest() != new_pin:
            raise ValueError("new_pin_not_bound_to_certificate")
        before = self.inspect()
        run(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--user",
                "10001:10001",
                "--mount",
                f"type=bind,source={target},target=/run/aegis-proxy,readonly",
                before["Image"],
                "--check",
            ]
        )
        health = self.health()
        if health["active_connections"] != 0 or health["state"] != "active":
            raise ValueError("proxy_not_quiescent")

        def rollback():
            backup = stage / "before"
            for name in ("server.pem", "server.key", "config.json"):
                atomic_file(self.live / name, (backup / name).read_bytes())
            try:
                run(["docker", "kill", "--signal", "HUP", self.container])
            except Exception:
                pass

        try:
            for name, data in files.items():
                atomic_file(self.live / name, data)
            run(["docker", "kill", "--signal", "HUP", self.container])
            for _ in range(20):
                health = self.health()
                if (
                    health["configuration_digest"] == desired
                    and health["reload_ok"]
                    and health["state"] == "active"
                ):
                    break
                if not health["reload_ok"] or health["state"] == "halted":
                    raise ValueError("reload_rejected")
                time.sleep(0.5)
            else:
                raise ValueError("reload_not_verified")
        except Exception:
            rollback()
            raise
        after = self.inspect()
        if after["Id"] != before["Id"] or after["Image"] != before["Image"]:
            raise ValueError("container_identity_changed")
        _prune_generations(root, current_generation=generation, retain=self.retained_generations)
        return self.status()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if os.geteuid() != 0:
        raise ValueError("root_required")
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise ValueError("request_too_large")
    request = json.loads(raw)
    agent = Agent(args.endpoint)
    if request == {"action": "status"}:
        result = agent.status()
    elif request.get("action") == "deploy":
        result = agent.deploy(request)
    else:
        raise ValueError("action_invalid")
    print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never include subprocess stderr, key bytes, input JSON or arbitrary paths.
        print('{"error":"renewal_operation_failed"}')
        raise SystemExit(1) from None
