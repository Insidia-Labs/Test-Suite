"""A sealed tool reaches only what its manifest lists, through the pinned proxy."""

import subprocess
from pathlib import Path
from typing import Any

import pytest

from insidia_bench.catalog.load import parse_tool
from insidia_bench.catalog.models import CatalogError
from insidia_bench.run import egress
from insidia_bench.setup.images import PROXY_IMAGE


class Docker:
    """Fake docker: the proxy answers at once; every call succeeds."""

    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(argv)
        out = "400" if "http://ibench-proxy:3128/" in argv else ""
        if argv[:2] == ["docker", "exec"]:
            out = (
                "1.0 0 172.19.0.3 TCP_TUNNEL/200 8746 CONNECT api.osv.dev:443 - HIER_DIRECT/x -\n"
                "1.1 0 172.19.0.3 TCP_DENIED/403 1600 CONNECT api.deps.dev:443 - HIER_NONE/- -\n"
                "1.2 0 172.19.0.3 TCP_DENIED/403 1600 GET http://example.com/x - HIER_NONE/- -\n"
            )
        return subprocess.CompletedProcess(argv, 0, out, "")


def test_the_proxy_allows_only_the_listed_hosts() -> None:
    conf = egress.squid_conf(("api.osv.dev", "api.example.com"))
    assert "acl allowed dstdomain api.osv.dev api.example.com" in conf
    assert conf.index("http_access allow allowed") < conf.index("http_access deny all")
    assert "http_access deny CONNECT !SSL_ports" in conf


def test_a_sealed_network_with_hosts_gets_the_proxy(tmp_path: Path) -> None:
    docker = Docker()
    gateways = {"ibench-gateway-vampi-5000": "c1"}
    sealed = egress.open_sealed("Run-1", ("api.osv.dev",), gateways, tmp_path, docker)
    assert sealed.network == "ibench-sealed-run-1" and sealed.proxy == "ibench-proxy-run-1"
    assert docker.calls[0] == ["docker", "network", "create", "--internal", sealed.network]
    connect = ["docker", "network", "connect", "--alias"]
    assert [*connect, "ibench-gateway-vampi-5000", sealed.network, "c1"] in docker.calls
    assert [*connect, "ibench-proxy", sealed.network, sealed.proxy] in docker.calls
    run = next(c for c in docker.calls if c[:3] == ["docker", "run", "-d"])
    assert PROXY_IMAGE in run and f"{tmp_path / 'squid.conf'}:/etc/squid/squid.conf:ro" in run
    env = sealed.env()
    assert env["HTTPS_PROXY"] == env["http_proxy"] == "http://ibench-proxy:3128"
    assert "ibench-gateway-vampi-5000" in env["NO_PROXY"].split(",")  # the target, directly
    docker.calls.clear()
    egress.close_sealed(sealed, docker)
    assert docker.calls == [
        ["docker", "rm", "-f", sealed.proxy],
        ["docker", "network", "disconnect", "-f", sealed.network, "c1"],
        ["docker", "network", "rm", sealed.network],
    ]


def test_the_proxy_log_is_kept_and_refused_hosts_are_named(tmp_path: Path) -> None:
    docker = Docker()
    sealed = egress.SealedNetwork("ibench-sealed-r", "ibench-proxy-r", {})
    denied = egress.keep_log(sealed, tmp_path / "egress.log", docker)
    assert denied == ["api.deps.dev", "example.com"]  # a tool that quietly did less shows
    assert "TCP_TUNNEL/200" in (tmp_path / "egress.log").read_text()
    assert egress.keep_log(egress.SealedNetwork("n", "", {}), tmp_path / "none.log", docker) == []


def test_a_tool_that_lists_no_hosts_gets_no_way_out(tmp_path: Path) -> None:
    docker = Docker()
    sealed = egress.open_sealed("r", (), {}, tmp_path, docker)
    assert sealed.proxy == "" and sealed.env() == {}
    assert docker.calls == [["docker", "network", "create", "--internal", "ibench-sealed-r"]]


TOOL = {"id": "t", "name": "T", "version": "1", "source": "s", "license": "MIT", "modes": {}}


@pytest.mark.parametrize("host", ["https://api.osv.dev", "api.osv.dev/v1", "*.osv.dev", "osv"])
def test_egress_lists_bare_host_names(host: str) -> None:
    assert parse_tool({**TOOL, "egress": ["api.osv.dev"]}, "x").egress == ("api.osv.dev",)
    with pytest.raises(CatalogError, match="host name"):
        parse_tool({**TOOL, "egress": [host]}, "x")
