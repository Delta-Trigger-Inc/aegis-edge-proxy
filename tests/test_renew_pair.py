import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from scripts.renew_pair import renew, validate_bundle
from tests.test_server import pair as pair


def test_renewal_preserves_trust_and_creates_bounded_overlap(pair, tmp_path):
    old, _, _ = pair
    output = tmp_path / "renewed"
    renew(old, output)
    assert validate_bundle(output) >= validate_bundle(old)
    for name in ("ca/ca.key", "ca/ca.pem", "edge/edge-signing.key", "proxy/proxy-signing.key"):
        assert (old / name).read_bytes() == (output / name).read_bytes()
    old_config = json.loads((old / "proxy/config.json").read_text())
    final = json.loads((output / "proxy/config.json").read_text())
    overlap = json.loads((output / "transition-proxy/config.json").read_text())
    old_pin = (
        x509.load_pem_x509_certificate((old / "edge/client.pem").read_bytes())
        .fingerprint(hashes.SHA256())
        .hex()
    )
    new_pin = (
        x509.load_pem_x509_certificate((output / "edge/client.pem").read_bytes())
        .fingerprint(hashes.SHA256())
        .hex()
    )
    assert old_pin != new_pin
    assert {c["certificate_sha256"] for c in overlap["authorized_clients"]} == {old_pin, new_pin}
    assert [c["certificate_sha256"] for c in final["authorized_clients"]] == [new_pin]
    assert {k: v for k, v in old_config.items() if k != "authorized_clients"} == {
        k: v for k, v in final.items() if k != "authorized_clients"
    }


@pytest.mark.parametrize("case", ["client_key", "ca_copy", "unfinished_overlap"])
def test_renewal_refuses_inconsistent_input_before_creating_candidate(pair, tmp_path, case):
    old, config_path, config = pair
    if case == "client_key":
        (old / "edge/client.key").write_bytes((old / "proxy/server.key").read_bytes())
    elif case == "ca_copy":
        (old / "edge/ca.pem").write_bytes((old / "proxy/server.pem").read_bytes())
    else:
        config["authorized_clients"].append(dict(config["authorized_clients"][0]))
        config_path.write_text(json.dumps(config))
    output = tmp_path / "must-not-exist"
    with pytest.raises(ValueError):
        renew(old, output)
    assert not output.exists()
