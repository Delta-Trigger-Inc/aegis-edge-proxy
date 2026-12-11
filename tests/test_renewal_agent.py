import base64
import hashlib
import json
import os
import stat

import pytest

import scripts.renewal_agent as renewal_agent
from scripts.renewal_agent import Agent, atomic_file


@pytest.mark.parametrize("identifier", ["../escape", "-option", "a/b", "a\nb", ""])
def test_helper_cannot_target_an_arbitrary_host_path(identifier):
    with pytest.raises(ValueError, match="endpoint_invalid"):
        Agent(identifier)


def test_helper_rejects_policy_edits_before_deployment(tmp_path):
    agent = Agent("customer-proxy")
    agent.live = tmp_path
    original = {
        "maximum_connections": 2,
        "authorized_clients": [
            {"certificate_sha256": "a" * 64, "signing_public_key": "/fixed/key.pem"}
        ],
    }
    (tmp_path / "config.json").write_text(json.dumps(original))
    request = {
        "action": "deploy",
        "generation": "generation-" + "a" * 24,
        "before_digest": "b" * 64,
        "client_certificate": "",
        "files": {
            "server.pem": "",
            "server.key": "",
            "config.json": base64.b64encode(
                json.dumps(original | {"maximum_connections": 500}).encode()
            ).decode(),
        },
    }
    with pytest.raises(ValueError, match="policy_or_trust_change_forbidden"):
        agent.deploy(request)
    assert json.loads((tmp_path / "config.json").read_text()) == original


def test_atomic_replacement_refuses_symlink_temporary(tmp_path):
    victim = tmp_path / "unrelated"
    victim.write_text("preserve")
    (tmp_path / "server.key.renewal-tmp").symlink_to(victim)
    with pytest.raises(OSError):
        atomic_file(tmp_path / "server.key", b"replacement")
    assert victim.read_text() == "preserve"


def test_proxy_files_remain_readable_to_runtime_under_private_umask(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    prior = os.umask(0o077)
    try:
        atomic_file(tmp_path / "server.key", b"synthetic-private-key")
    finally:
        os.umask(prior)
    assert stat.S_IMODE((tmp_path / "server.key").stat().st_mode) == 0o640


def _setup_deploy_fixture(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "fchown", lambda *args: None)
    monkeypatch.setattr(os, "chown", lambda *args: None)
    monkeypatch.setattr(renewal_agent.time, "sleep", lambda *_: None)

    agent = Agent("customer-proxy")
    agent.base = tmp_path
    agent.live = tmp_path / "proxy"
    agent.live.mkdir()

    old_pin = "a" * 64
    new_pin = "b" * 64
    original_cfg = {
        "maximum_connections": 2,
        "authorized_clients": [
            {"certificate_sha256": old_pin, "signing_public_key": "/fixed/key.pem"}
        ],
    }
    candidate_cfg = {
        "maximum_connections": 2,
        "authorized_clients": [
            {"certificate_sha256": new_pin, "signing_public_key": "/fixed/key.pem"},
            {"certificate_sha256": old_pin, "signing_public_key": "/fixed/key.pem"},
        ],
    }
    original_cfg_bytes = json.dumps(original_cfg).encode()
    candidate_cfg_bytes = json.dumps(candidate_cfg).encode()

    (agent.live / "config.json").write_bytes(original_cfg_bytes)
    (agent.live / "server.pem").write_bytes(b"OLD-SERVER-CERT")
    (agent.live / "server.key").write_bytes(b"OLD-SERVER-KEY")
    (agent.live / "ca.pem").write_bytes(b"CA-CERT")
    (agent.live / "proxy-signing.key").write_bytes(b"PROXY-SIGNING-KEY")
    (agent.live / "edge-signing-public.pem").write_bytes(b"EDGE-SIGNING-PUB")

    client_der = b"DER-BYTES-FOR-NEW-CLIENT"
    new_pin = hashlib.sha256(client_der).hexdigest()
    candidate_cfg["authorized_clients"][0]["certificate_sha256"] = new_pin
    candidate_cfg_bytes = json.dumps(candidate_cfg).encode()

    request = {
        "action": "deploy",
        "generation": "generation-" + "1" * 24,
        "before_digest": hashlib.sha256(original_cfg_bytes).hexdigest(),
        "client_certificate": base64.b64encode(b"NEW-CLIENT-PEM").decode(),
        "files": {
            "server.pem": base64.b64encode(b"NEW-SERVER-CERT").decode(),
            "server.key": base64.b64encode(b"NEW-SERVER-KEY").decode(),
            "config.json": base64.b64encode(candidate_cfg_bytes).decode(),
        },
    }
    return agent, request, original_cfg_bytes, client_der


def test_deploy_fails_fast_and_rolls_back_when_reload_ok_false(tmp_path, monkeypatch):
    agent, request, original_cfg_bytes, client_der = _setup_deploy_fixture(tmp_path, monkeypatch)
    signals = []
    health_calls = 0

    def fake_run(args):
        if args[:2] == ["openssl", "x509"]:
            return client_der
        if args[:3] == ["docker", "kill", "--signal"]:
            signals.append(args)
            return b""
        return b""

    def fake_health():
        nonlocal health_calls
        health_calls += 1
        if health_calls == 1:
            return {
                "active_connections": 0,
                "state": "active",
                "reload_ok": True,
                "configuration_digest": request["before_digest"],
                "certificate_expires_at": "2099-01-01T00:00:00+00:00",
            }
        return {
            "active_connections": 0,
            "state": "halted",
            "reload_ok": False,
            "configuration_digest": request["before_digest"],
            "certificate_expires_at": "2099-01-01T00:00:00+00:00",
        }

    monkeypatch.setattr(renewal_agent, "run", fake_run)
    monkeypatch.setattr(agent, "inspect", lambda: {"Id": "cid-1", "Image": "sha256:img"})
    monkeypatch.setattr(agent, "health", fake_health)

    with pytest.raises(ValueError, match="reload_rejected"):
        agent.deploy(request)

    # Failed fast on the very first post-HUP poll (1 pre-check + 1 post-HUP poll = 2 total).
    assert health_calls == 2
    # Sent HUP for deploy and a second HUP to recover after rollback.
    assert signals == [
        ["docker", "kill", "--signal", "HUP", "aegis-customer-proxy"],
        ["docker", "kill", "--signal", "HUP", "aegis-customer-proxy"],
    ]
    assert (agent.live / "config.json").read_bytes() == original_cfg_bytes
    assert (agent.live / "server.pem").read_bytes() == b"OLD-SERVER-CERT"
    assert (agent.live / "server.key").read_bytes() == b"OLD-SERVER-KEY"


def test_deploy_rolls_back_and_signals_hup_on_reload_timeout(tmp_path, monkeypatch):
    agent, request, original_cfg_bytes, client_der = _setup_deploy_fixture(tmp_path, monkeypatch)
    signals = []
    health_calls = 0

    def fake_run(args):
        if args[:2] == ["openssl", "x509"]:
            return client_der
        if args[:3] == ["docker", "kill", "--signal"]:
            signals.append(args)
            return b""
        return b""

    def fake_health():
        nonlocal health_calls
        health_calls += 1
        return {
            "active_connections": 0,
            "state": "active",
            "reload_ok": True,
            "configuration_digest": request["before_digest"],
            "certificate_expires_at": "2099-01-01T00:00:00+00:00",
        }

    monkeypatch.setattr(renewal_agent, "run", fake_run)
    monkeypatch.setattr(agent, "inspect", lambda: {"Id": "cid-1", "Image": "sha256:img"})
    monkeypatch.setattr(agent, "health", fake_health)

    with pytest.raises(ValueError, match="reload_not_verified"):
        agent.deploy(request)

    assert health_calls == 21
    assert signals == [
        ["docker", "kill", "--signal", "HUP", "aegis-customer-proxy"],
        ["docker", "kill", "--signal", "HUP", "aegis-customer-proxy"],
    ]
    assert (agent.live / "config.json").read_bytes() == original_cfg_bytes
    assert (agent.live / "server.pem").read_bytes() == b"OLD-SERVER-CERT"
    assert (agent.live / "server.key").read_bytes() == b"OLD-SERVER-KEY"


def _seed_old_generation(root, name, mtime_ns):
    gen = root / name
    before = gen / "before"
    staged = gen / ("f" * 64)
    before.mkdir(parents=True)
    staged.mkdir(parents=True)
    for rel, content in (
        ("before/server.key", b"SECRET-OLD-SERVER-KEY-" + name.encode()),
        ("before/proxy-signing.key", b"SECRET-OLD-SIGNING-KEY-" + name.encode()),
        ("before/config.json", b"{}"),
        ("baseline", b"0" * 64),
        (f"{'f' * 64}/server.key", b"SECRET-STAGED-KEY-" + name.encode()),
    ):
        target = gen / rel
        target.write_bytes(content)
    os.utime(gen, ns=(mtime_ns, mtime_ns))
    return gen


def test_deploy_prunes_old_generations_and_zeroes_key_files_after_verification(
    tmp_path, monkeypatch
):
    agent, request, _, client_der = _setup_deploy_fixture(tmp_path, monkeypatch)
    root = agent.base / "automatic-renewal"
    root.mkdir(mode=0o700)

    old_1 = _seed_old_generation(root, "generation-" + "a" * 24, 1_000_000_000)
    old_2 = _seed_old_generation(root, "generation-" + "b" * 24, 2_000_000_000)
    keep_1 = _seed_old_generation(root, "generation-" + "c" * 24, 3_000_000_000)
    keep_2 = _seed_old_generation(root, "generation-" + "d" * 24, 4_000_000_000)

    # Unrelated directory and symlink pointing outside must never be followed or wiped.
    unrelated = root / "operator-notes"
    unrelated.mkdir()
    (unrelated / "keep.txt").write_text("keep")

    outside = tmp_path / "outside-target"
    outside.mkdir()
    (outside / "important.key").write_bytes(b"DO-NOT-TOUCH")
    symlink_gen = root / ("generation-" + "e" * 24)
    symlink_gen.symlink_to(outside)

    candidate_digest = hashlib.sha256(
        base64.b64decode(request["files"]["config.json"])
    ).hexdigest()

    def fake_run(args):
        if args[:2] == ["openssl", "x509"]:
            return client_der
        return b""

    health_calls = 0

    def fake_health():
        nonlocal health_calls
        health_calls += 1
        if health_calls == 1:
            return {
                "active_connections": 0,
                "state": "active",
                "reload_ok": True,
                "configuration_digest": request["before_digest"],
                "certificate_expires_at": "2099-01-01T00:00:00+00:00",
            }
        return {
            "active_connections": 0,
            "state": "active",
            "reload_ok": True,
            "configuration_digest": candidate_digest,
            "certificate_expires_at": "2099-01-01T00:00:00+00:00",
        }

    unlinked_contents = {}
    orig_unlink = os.unlink

    def spy_unlink(path, *args, **kwargs):
        p = str(path)
        if not os.path.islink(p) and os.path.isfile(p):
            with open(p, "rb") as fh:
                unlinked_contents[p] = fh.read()
        return orig_unlink(path, *args, **kwargs)

    monkeypatch.setattr(renewal_agent, "run", fake_run)
    monkeypatch.setattr(agent, "inspect", lambda: {"Id": "cid-1", "Image": "sha256:img"})
    monkeypatch.setattr(agent, "health", fake_health)
    monkeypatch.setattr(renewal_agent.os, "unlink", spy_unlink)

    status = agent.deploy(request)
    assert status["loaded_configuration_digest"] == candidate_digest

    # Latest 3 generations retained: current + keep_2 + keep_1.
    assert (root / request["generation"]).is_dir()
    assert keep_2.is_dir()
    assert keep_1.is_dir()
    assert not old_1.exists()
    assert not old_2.exists()

    # Pruned key files were zeroed before unlinking.
    pruned_keys = [
        str(old_1 / "before/server.key"),
        str(old_1 / "before/proxy-signing.key"),
        str(old_2 / "before/server.key"),
        str(old_2 / "before/proxy-signing.key"),
    ]
    for key_path in pruned_keys:
        assert key_path in unlinked_contents
        assert len(unlinked_contents[key_path]) > 0
        assert set(unlinked_contents[key_path]) == {0}

    # Unrelated directory and symlink target remain untouched.
    assert (unrelated / "keep.txt").read_text() == "keep"
    assert symlink_gen.is_symlink()
    assert (outside / "important.key").read_bytes() == b"DO-NOT-TOUCH"


def test_deploy_does_not_prune_generations_on_failed_reload(tmp_path, monkeypatch):
    agent, request, _, client_der = _setup_deploy_fixture(tmp_path, monkeypatch)
    root = agent.base / "automatic-renewal"
    root.mkdir(mode=0o700)

    old_dirs = [
        _seed_old_generation(root, f"generation-{ch * 24}", (idx + 1) * 1_000_000_000)
        for idx, ch in enumerate("abcd")
    ]

    def fake_run(args):
        if args[:2] == ["openssl", "x509"]:
            return client_der
        return b""

    health_calls = 0

    def fake_health():
        nonlocal health_calls
        health_calls += 1
        if health_calls == 1:
            return {
                "active_connections": 0,
                "state": "active",
                "reload_ok": True,
                "configuration_digest": request["before_digest"],
                "certificate_expires_at": "2099-01-01T00:00:00+00:00",
            }
        return {
            "active_connections": 0,
            "state": "halted",
            "reload_ok": False,
            "configuration_digest": request["before_digest"],
            "certificate_expires_at": "2099-01-01T00:00:00+00:00",
        }

    monkeypatch.setattr(renewal_agent, "run", fake_run)
    monkeypatch.setattr(agent, "inspect", lambda: {"Id": "cid-1", "Image": "sha256:img"})
    monkeypatch.setattr(agent, "health", fake_health)

    with pytest.raises(ValueError, match="reload_rejected"):
        agent.deploy(request)

    for directory in old_dirs:
        assert directory.is_dir()
