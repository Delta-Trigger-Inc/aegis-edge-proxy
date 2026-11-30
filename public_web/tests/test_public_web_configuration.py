import pytest

from public_web.configure import configuration

ARGS = dict(
    public_host="links.example.test",
    edge_origin="https://edge.example.test",
    cloud_origin="https://cloud.example.test",
    tenant_id="tenant-example",
)


@pytest.mark.parametrize(
    "changes",
    [
        {"public_host": "links.example.test\nrespond 200"},
        {"public_host": "127.0.0.1"},
        {"edge_origin": "http://edge.example.test"},
        {"edge_origin": "https://admin:secret@edge.example.test"},
        {"cloud_origin": "https://cloud.example.test/private"},
        {"cloud_origin": "https://cloud.example.test?destination=https://outside.test"},
        {"tenant_id": "../another-tenant"},
    ],
)
def test_invalid_config_cannot_inject_routes_or_upstreams(changes):
    with pytest.raises(ValueError):
        configuration(**(ARGS | changes))


def test_existing_web_server_and_smtp_listeners_are_not_reconfigured():
    result = configuration(**ARGS)
    assert "disable_http_challenge" in result
    assert "auto_https disable_redirects" in result
    assert "https_port 8443" in result
    assert "method POST" in result
    assert "/edge/v1" not in result
    assert 'respond "Not found" 404' in result
    assert "/shared/assets/tenant-example/{re.asset.1}" in result
    assert "header_up -Cookie" in result
    assert "header_up -Authorization" in result
    assert "request>uri delete" in result
