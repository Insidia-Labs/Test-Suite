"""Sealed runs reach the internet only through a pinned forward proxy, and only the hosts
their tool's manifest lists under ``egress`` (OSV-Scanner's api.osv.dev, say).

The tool's container is alone on a network of its own that Docker marks internal, so it
has no route out. The proxy sits on that network and on Docker's default one, and its
allowlist is the manifest's. A tool that lists no hosts gets no proxy and no way out at
all. A live target's gateways join the network under the names the tool already uses.
"""

import subprocess
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from insidia_bench.process import Runner
from insidia_bench.run.docker_ops import DockerError
from insidia_bench.setup.images import PROBE_IMAGE, PROXY_IMAGE

PROXY_ALIAS = "ibench-proxy"
NETWORK_PREFIX = "ibench-sealed-"  # then the run's name, lowercased
PROXY_PREFIX = "ibench-proxy-"
PROXY_PORT = 3128
READY_SECONDS = 60
ACCESS_LOG = "/var/log/squid/access.log"  # read back before the proxy goes


@dataclass(frozen=True)
class SealedNetwork:
    network: str
    proxy: str  # the proxy's container, "" when the tool may reach no host
    gateways: Mapping[str, str]  # alias -> container of the live target's gateways

    def env(self) -> dict[str, str]:
        """The proxy variables for the tool; the target's gateways are reached directly."""
        if not self.proxy:
            return {}
        url = f"http://{PROXY_ALIAS}:{PROXY_PORT}"
        direct = ",".join(["localhost", "127.0.0.1", *self.gateways])
        names = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
        return {**dict.fromkeys(names, url), "NO_PROXY": direct, "no_proxy": direct}


def squid_conf(hosts: Sequence[str]) -> str:
    """Allow HTTP and HTTPS (CONNECT on 443) to the listed hosts, and nothing else."""
    return "\n".join(
        [
            f"http_port {PROXY_PORT}",
            f"acl allowed dstdomain {' '.join(hosts)}",
            "acl SSL_ports port 443",
            "acl Safe_ports port 80 443",
            "acl CONNECT method CONNECT",
            "http_access deny !Safe_ports",
            "http_access deny CONNECT !SSL_ports",
            "http_access allow allowed",
            "http_access deny all",
            "cache deny all",
            f"access_log stdio:{ACCESS_LOG}",
            "cache_log stdio:/dev/stderr",
            "pid_filename none",
            "",
        ]
    )


def _docker(argv: Sequence[str], runner: Runner) -> str:
    done = runner(list(argv), capture_output=True, text=True, check=False, timeout=120)
    if done.returncode != 0:
        raise DockerError(f"{' '.join(argv[:3])} failed: {done.stderr.strip()[-300:]}")
    return str(done.stdout)


def open_sealed(
    run_name: str,
    hosts: Sequence[str],
    gateways: Mapping[str, str],
    conf_dir: Path,
    runner: Runner = subprocess.run,
) -> SealedNetwork:
    """The run's internal network, its gateways on it, and the proxy if any host is listed."""
    name = run_name.lower()
    network = NETWORK_PREFIX + name
    _docker(["docker", "network", "create", "--internal", network], runner)
    for alias, container in gateways.items():
        _docker(["docker", "network", "connect", "--alias", alias, network, container], runner)
    if not hosts:
        return SealedNetwork(network, "", gateways)
    conf = conf_dir / "squid.conf"
    conf.write_text(squid_conf(hosts), encoding="utf-8")
    proxy = PROXY_PREFIX + name
    mount = f"{conf}:/etc/squid/squid.conf:ro"
    _docker(["docker", "run", "-d", "--name", proxy, "-v", mount, PROXY_IMAGE], runner)
    _docker(["docker", "network", "connect", "--alias", PROXY_ALIAS, network, proxy], runner)
    sealed = SealedNetwork(network, proxy, gateways)
    _wait_ready(sealed, runner)
    return sealed


def _wait_ready(sealed: SealedNetwork, runner: Runner) -> None:
    """Squid answers a bare request with 400 once it listens."""
    probe = ["docker", "run", "--rm", "--network", sealed.network, PROBE_IMAGE, "-s"]
    probe += ["-o", "/dev/null", "-w", "%{http_code}", "--max-time", "5"]
    deadline = time.monotonic() + READY_SECONDS
    while time.monotonic() < deadline:
        done = runner(
            [*probe, f"http://{PROXY_ALIAS}:{PROXY_PORT}/"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if str(done.stdout).strip() == "400":
            return
        time.sleep(1)
    close_sealed(sealed, runner)
    raise DockerError("the egress proxy did not start")


def keep_log(sealed: SealedNetwork, path: Path, runner: Runner = subprocess.run) -> list[str]:
    """Save the proxy's access log (every host the tool reached, and every refusal) and
    return the hosts it refused: a tool that needed one did less than it would outside."""
    if not sealed.proxy:
        return []
    done = runner(
        ["docker", "exec", sealed.proxy, "cat", ACCESS_LOG],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    text = str(done.stdout)
    path.write_text(text, encoding="utf-8")
    refused = set()
    for line in text.splitlines():
        fields = line.split()
        if len(fields) > 6 and fields[3].startswith("TCP_DENIED"):
            target = fields[6]
            refused.add(urlsplit(target).hostname or target.rsplit(":", 1)[0])
    return sorted(refused)


def close_sealed(sealed: SealedNetwork, runner: Runner = subprocess.run) -> None:
    """Remove the proxy and the network; the gateways stay, for the target's own stop."""
    steps = [["docker", "rm", "-f", sealed.proxy]] if sealed.proxy else []
    steps += [
        ["docker", "network", "disconnect", "-f", sealed.network, container]
        for container in sealed.gateways.values()
    ]
    steps.append(["docker", "network", "rm", sealed.network])
    for argv in steps:
        runner(argv, capture_output=True, text=True, check=False, timeout=120)


def gateway_containers(
    project: str, services: Sequence[str], runner: Runner = subprocess.run
) -> dict[str, str]:
    """service name -> container id of a live target's gateways."""
    found = {}
    for service in services:
        out = _docker(
            [
                "docker",
                "ps",
                "-q",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--filter",
                f"label=com.docker.compose.service={service}",
            ],
            runner,
        ).split()
        if not out:
            raise DockerError(f"no running gateway {service} in {project}")
        found[service] = out[0]
    return found
