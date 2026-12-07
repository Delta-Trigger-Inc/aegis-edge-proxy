import json
from types import SimpleNamespace

import pytest

from public_web.legacy_egress import TITLE, apply, owned_rules


def fixture_run(*, address="172.17.0.3", title=TITLE):
    calls = []
    comment = "aegis-public-egress-aegis-public-test"
    record = {
        "Config": {"Labels": {"org.opencontainers.image.title": title}},
        "HostConfig": {"NetworkMode": "bridge"},
        "State": {"Running": True},
        "NetworkSettings": {"Networks": {"bridge": {"IPAddress": address}}},
    }

    def run(args, **kwargs):
        calls.append(args)
        if args[0] == "docker":
            output = json.dumps([record])
        elif "-S" in args:
            output = (
                "-A POSTROUTING -s 10.0.0.0/8 -j MASQUERADE\n"
                f"-A POSTROUTING -s 172.17.0.2/32 -p udp --dport 53 "
                f"-m comment --comment {comment} -j MASQUERADE\n"
            )
        else:
            output = ""
        return SimpleNamespace(stdout=output, returncode=1 if "-C" in args else 0)

    return calls, run


def test_replacement_reconciles_only_owned_ip_and_dns_https_rules():
    calls, run = fixture_run()
    assert apply("aegis-public-test", run=run)["source_ip"] == "172.17.0.3"
    deleted = [c for c in calls if "-D" in c]
    added = [c for c in calls if "-A" in c]
    assert len(deleted) == 1 and "172.17.0.2/32" in deleted[0]
    assert len(added) == 3 and all("172.17.0.3/32" in c for c in added)
    assert {(c[c.index("-p") + 1], c[c.index("--dport") + 1]) for c in added} == {
        ("udp", "53"), ("tcp", "53"), ("tcp", "443")
    }
    assert all("10.0.0.0/8" not in c for c in deleted + added)


@pytest.mark.parametrize("changes", [{"address": "8.8.8.8"}, {"title": "Unrelated service"}])
def test_wrong_container_cannot_modify_firewall(changes):
    calls, run = fixture_run(**changes)
    with pytest.raises(ValueError):
        apply("aegis-public-test", run=run)
    assert all(c[0] == "docker" for c in calls)


def test_remove_does_not_need_container_and_preserves_other_rules():
    calls, run = fixture_run()
    apply("aegis-public-test", remove=True, run=run)
    assert all(c[0] != "docker" and "-A" not in c for c in calls)
    deleted = [c for c in calls if "-D" in c]
    assert len(deleted) == 1 and "10.0.0.0/8" not in deleted[0]


def test_owned_rules_ignores_trailing_comment_flag_without_value():
    comment = "aegis-public-egress-aegis-public-test"
    output = (
        "-A POSTROUTING -s 172.17.0.2/32 -m comment --comment\n"
        f"-A POSTROUTING -s 172.17.0.3/32 -m comment --comment {comment} -j MASQUERADE\n"
    )
    matched = list(owned_rules(output, comment))
    assert len(matched) == 1
    assert "172.17.0.3/32" in matched[0]
