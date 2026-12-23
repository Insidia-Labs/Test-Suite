"""Network isolation of live targets, docker wrappers, and running adapters."""

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from insidia_bench.catalog.models import Expose
from insidia_bench.enums import RunStatus
from insidia_bench.process import (
    AdapterError,
    ExecResult,
    clean_env,
    execute,
    final_status,
    render_command,
)
from insidia_bench.run import docker_ops
from insidia_bench.run.isolation import (
    EDGE_NETWORK,
    IsolationError,
    auto_exposes,
    container_port,
    isolate,
    target_networks,
    violations,
)
from insidia_bench.setup.images import GATEWAY_IMAGE

XBOW_LIKE = {
    "services": {
        "db": {"build": "./mysql", "expose": ["3306:3306"]},
        "web": {
            "build": {"context": "./app", "args": ["FLAG"]},
            "ports": [80],
            "container_name": "fixed",
            "environment": ["A=1", "B"],
        },
    }
}


@pytest.mark.parametrize(
    ("service", "problem"),
    [
        ({"network_mode": "host"}, "network_mode host"),
        ({"network_mode": "bridge"}, "network_mode bridge"),
        ({"network_mode": "container:abc"}, "network_mode container:abc"),
        ({"network_mode": "service:ghost"}, "network_mode service:ghost"),
        ({"privileged": True}, "privileged"),
        ({"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]}, "Docker socket"),
        ({"volumes": ["/etc:/host-etc:ro"]}, "outside the project: /etc"),
        ({"volumes": ["../../..:/up"]}, "outside the project: ../../.."),
        ({"volumes": ["${HOME}/.ssh:/k"]}, "uses a variable"),
        ({"volumes": [{"type": "bind", "source": "/", "target": "/h"}]}, "outside the project: /"),
        ({"cap_add": ["NET_ADMIN"]}, "cap_add"),
        ({"cap_add": ["CAP_DAC_READ_SEARCH"]}, "cap_add"),
        ({"security_opt": ["seccomp:unconfined"]}, "unconfined"),
        ({"pid": "host"}, "pid: host"),
        ({"uts": "host"}, "uts: host"),
        ({"ipc": "container:abc"}, "ipc: container:abc"),
        ({"devices": ["/dev/kvm"]}, "devices"),
        ({"extends": {"file": "x.yml", "service": "y"}}, "extends"),
        ({"volumes_from": ["container:abc"]}, "volumes_from"),
        ({"build": "/srv/elsewhere"}, "build context outside the project"),
        ({"build": {"context": "../.."}}, "build context outside the project"),
        ({"build": {"context": "https://github.com/x/y.git"}}, "remote build context"),
        ({"build": {"context": ".", "dockerfile": "/etc/Dockerfile"}}, "dockerfile outside"),
        ({"env_file": ["../secrets.env"]}, "env_file outside the project"),
        ({"env_file": "/root/.env"}, "env_file outside the project"),
        ({"extra_hosts": ["host.docker.internal:host-gateway"]}, "extra_hosts"),
        ({"dns": ["8.8.8.8"]}, "dns"),
    ],
)
def test_violations_refuse_escape_hatches(service: dict[str, Any], problem: str) -> None:
    found = violations({"services": {"s": service}})
    assert any(problem in p for p in found)
    with pytest.raises(IsolationError, match="refusing"):
        isolate({"services": {"s": service}}, {})


def test_relative_binds_and_named_volumes_are_fine() -> None:
    spec = {
        "services": {
            "s": {
                "volumes": [
                    "./data:/data",
                    "dbdata:/var/lib/mysql",
                    {"type": "volume", "source": "x", "target": "/x"},
                ]
            }
        }
    }
    assert violations(spec) == []


def test_top_level_escape_hatches_refused() -> None:
    assert violations({"services": {}, "networks": {"n": {"external": True}}})
    assert violations({"services": {}, "include": ["other.yml"]})
    device = {"driver_opts": {"type": "none", "o": "bind", "device": "/"}}
    assert violations({"services": {}, "volumes": {"root": device}})
    assert violations({"services": {}, "volumes": {"ext": {"external": True}}})
    assert violations({"services": {}, "volumes": {"data": None}}) == []


def test_network_mode_inside_the_project_is_allowed() -> None:
    spec = {
        "services": {"db": {}, "app": {"network_mode": "service:db"}, "x": {"network_mode": "none"}}
    }
    assert violations(spec) == []


@pytest.mark.parametrize("kind", ["secrets", "configs"])
def test_secrets_and_configs_must_stay_inside_the_project(kind: str) -> None:
    inside = {"services": {}, kind: {"a": {"file": "./certs/a.pem"}}}
    assert violations(inside) == []
    for source in ("/etc/shadow", "../../.ssh/id_rsa", "~/.aws/credentials"):
        found = violations({"services": {}, kind: {"a": {"file": source}}})
        assert any(f"{kind} a" in v and "outside the project" in v for v in found), found
    assert violations({"services": {}, kind: {"a": {"external": True}}})


def test_plain_builds_and_env_files_stay_allowed() -> None:
    service = {"build": {"context": "./app", "dockerfile": "Dockerfile"}, "env_file": ".env"}
    assert violations({"services": {"s": service}}) == []
    assert violations({"services": {"s": {"build": "."}}}) == []


def test_isolate_makes_networks_internal_and_adds_gateway() -> None:
    expose = Expose("web", 80)
    out = isolate(
        XBOW_LIKE, {expose: 41234}, env={"vulnerable": "0"}, build_args={"FLAG": "FLAG{x}"}
    )
    web = out["services"]["web"]
    assert "ports" not in web and "container_name" not in web
    assert web["build"] == {"context": "./app", "args": {"FLAG": "FLAG{x}"}}
    assert web["environment"] == {"A": "1", "B": "", "vulnerable": "0"}
    assert out["services"]["db"]["build"] == {"context": "./mysql", "args": {"FLAG": "FLAG{x}"}}
    assert out["services"]["db"]["expose"] == ["3306"]  # "3306:3306" normalized
    gateway = out["services"]["ibench-gateway-web-80"]
    assert gateway["image"] == GATEWAY_IMAGE
    assert gateway["ports"] == ["127.0.0.1:41234:80"]
    assert gateway["networks"] == ["default", EDGE_NETWORK]
    assert out["networks"]["default"] == {"internal": True}
    assert out["networks"][EDGE_NETWORK] == {"driver": "bridge"}
    assert XBOW_LIKE["services"]["web"]["ports"] == [80]  # the input is untouched
    assert target_networks(out, "proj") == ["proj_default"]


def test_isolate_named_networks_and_unknown_service() -> None:
    spec = {"services": {"app": {"networks": ["dvwa"]}}, "networks": {"dvwa": None}}
    out = isolate(spec, {Expose("app", 80): 1})
    assert out["networks"]["dvwa"] == {"internal": True}
    assert out["services"]["ibench-gateway-app-80"]["networks"] == ["dvwa", EDGE_NETWORK]
    assert target_networks(out, "p") == ["p_dvwa"]
    with pytest.raises(IsolationError, match="not in the compose file"):
        isolate(spec, {Expose("ghost", 1): 2})


@pytest.mark.parametrize(
    ("entry", "port"),
    [
        (80, 80),
        ("8080:80", 80),
        ("127.0.0.1:4280:80", 80),
        ("5000/tcp", 5000),
        ("8000-8010:8000-8010", 8000),
        ({"target": 3000, "published": 3}, 3000),
        ("x", None),
    ],
)
def test_container_port_forms(entry: Any, port: int | None) -> None:
    assert container_port(entry) == port


def test_auto_exposes() -> None:
    assert auto_exposes(XBOW_LIKE) == [Expose("web", 80)]


class FakeRunner:
    def __init__(self, codes: Sequence[int]) -> None:
        self.codes = list(codes)
        self.calls: list[list[str]] = []

    def __call__(self, argv: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(argv))
        return subprocess.CompletedProcess(argv, self.codes.pop(0), "", "boom\n")


def test_compose_project_argv_and_errors(tmp_path: Path) -> None:
    project = docker_ops.ComposeProject("ibench-x", tmp_path / "c.yml", tmp_path)
    runner = FakeRunner([0, 0])
    docker_ops.compose_up(project, runner)
    docker_ops.compose_down(project, runner)
    assert runner.calls[0][:4] == ["docker", "compose", "-p", "ibench-x"]
    assert runner.calls[0][-4:] == ["up", "-d", "--build", "--wait"]
    assert "down" in runner.calls[1] and "-v" in runner.calls[1]
    with pytest.raises(docker_ops.DockerError, match="boom"):
        docker_ops.compose_up(project, FakeRunner([1]))


def test_egress_probe() -> None:
    blocked = FakeRunner([6, 28])
    assert not docker_ops.egress_open("its_default", blocked)
    assert blocked.calls[0][:5] == ["docker", "run", "--rm", "--network", "its_default"]
    assert docker_ops.egress_open("its_default", FakeRunner([7, 0]))
    assert docker_ops.egress_open("its_default", FakeRunner([35]))  # TLS error: it got out


def test_egress_probe_that_cannot_run_is_an_error_not_blocked() -> None:
    with pytest.raises(docker_ops.DockerError, match="could not run"):
        docker_ops.egress_open("its_missing", FakeRunner([125]))


def test_free_port_and_wait_http_guard() -> None:
    import socket

    assert 0 < docker_ops.free_port() < 65536
    with pytest.raises(ValueError):
        docker_ops.wait_http("http://example.com")
    # Keep the port bound but not listening, so nothing else can take it during the check
    # and every connection is refused.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as held:
        held.bind(("127.0.0.1", 0))
        port = held.getsockname()[1]
        assert not docker_ops.wait_http(f"http://127.0.0.1:{port}/", 0.3, 0.1)


def test_render_command_fills_each_argument() -> None:
    argv = render_command(
        "bash {adapter_dir}/dast.sh {target_url} --name '{task_id}'",
        {"adapter_dir": "/a", "target_url": "http://x; rm -rf /", "task_id": "a b"},
    )
    assert argv == ["bash", "/a/dast.sh", "http://x; rm -rf /", "--name", "a b"]
    with pytest.raises(AdapterError, match="unknown placeholder"):
        render_command("run {nope}", {})
    with pytest.raises(AdapterError):
        render_command("", {})
    with pytest.raises(AdapterError):
        render_command("run 'unclosed", {})


def test_clean_env_drops_everything_else(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "nope")
    monkeypatch.setenv("MODEL_KEY", "yes")
    env = clean_env(["MODEL_KEY"], {"IBENCH_OUT_DIR": "/o"})
    assert "AWS_SECRET_ACCESS_KEY" not in env and env["MODEL_KEY"] == "yes"
    assert env["IBENCH_OUT_DIR"] == "/o"


def test_execute_statuses(tmp_path: Path) -> None:
    env = clean_env((), {})
    ok = execute([sys.executable, "-c", "print('hi')"], tmp_path, env, 30, tmp_path / "a")
    assert ok.status == RunStatus.OK and ok.exit_code == 0
    assert (tmp_path / "a" / "stdout.log").read_text().strip() == "hi"
    bad = execute([sys.executable, "-c", "raise SystemExit(3)"], tmp_path, env, 30, tmp_path / "b")
    assert (bad.status, bad.exit_code) == (RunStatus.ERROR, 3)
    slow = execute(
        [sys.executable, "-c", "import time; time.sleep(5)"], tmp_path, env, 1, tmp_path / "c"
    )
    assert slow.status == RunStatus.TIMEOUT
    missing = execute(["/no/such/tool"], tmp_path, env, 5, tmp_path / "d")
    assert missing.status == RunStatus.TOOL_MISSING


def test_final_status_requires_output(tmp_path: Path) -> None:
    ok = ExecResult(RunStatus.OK, 0, 1.0)
    assert final_status(ok, tmp_path / "missing.sarif") == RunStatus.NO_OUTPUT
    (tmp_path / "r.sarif").write_text("{}")
    assert final_status(ok, tmp_path / "r.sarif") == RunStatus.OK
    assert (
        final_status(ExecResult(RunStatus.ERROR, 2, 1.0), tmp_path / "r.sarif") == RunStatus.ERROR
    )
    assert final_status(ok, None) == RunStatus.OK


def test_timeout_stops_the_whole_process_group(tmp_path: Path) -> None:
    marker = tmp_path / "child-still-running"
    script = f"(sleep 3; touch {marker}) & sleep 30"
    called: list[str] = []
    result = execute(
        ["sh", "-c", script],
        tmp_path,
        clean_env((), {}),
        1,
        tmp_path / "l",
        on_timeout=lambda: called.append("cleanup"),
    )
    assert result.status == RunStatus.TIMEOUT and called == ["cleanup"]
    import time

    time.sleep(3.5)
    assert not marker.exists()  # the background child was killed with its group


def test_wait_tcp_needs_a_greeting() -> None:
    import socket
    import threading

    with pytest.raises(ValueError):
        docker_ops.wait_tcp("example.com", 80)

    def serve(server: socket.socket, greet: bool) -> None:
        conn, _ = server.accept()
        with conn:
            if greet:
                conn.sendall(b" [bot] hi\n")

    for greet in (True, False):  # a gateway with nothing behind it accepts, then says nothing
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            threading.Thread(target=serve, args=(server, greet), daemon=True).start()
            port = server.getsockname()[1]
            assert docker_ops.wait_tcp("127.0.0.1", port, 0.5, 0.1) is greet


def test_model_probe_runs_on_the_edge_network() -> None:
    runner = FakeRunner([0, 28])
    assert docker_ops.model_reachable("ibench-p_ibench-edge", "172.17.0.1", 8000, runner)
    assert not docker_ops.model_reachable("ibench-p_ibench-edge", "172.17.0.1", 8000, runner)
    assert runner.calls[0][:5] == ["docker", "run", "--rm", "--network", "ibench-p_ibench-edge"]
    assert runner.calls[0][-1] == "http://172.17.0.1:8000/v1/models"
    with pytest.raises(docker_ops.DockerError, match="could not run"):
        docker_ops.model_reachable("ibench-p_ibench-edge", "172.17.0.1", 8000, FakeRunner([125]))
