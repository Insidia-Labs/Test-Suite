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
