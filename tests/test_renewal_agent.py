import base64
import json
import os
import stat

import pytest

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
