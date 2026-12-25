# Insidia Bench

A tool-agnostic suite for measuring security tools against public, intentionally
vulnerable targets and benchmarks, from DVWA and Juice Shop up to CVE-Bench,
Cybench and BountyBench. Every tool connects the same way and is scored against
answer keys written by each target's authors.

The rules that keep it fair are in [METHODOLOGY.md](METHODOLOGY.md): answers come
from upstream, tools never see them, targets are pinned and have no internet
access, crashes are never counted as clean results, every vulnerable set has a
clean control, and contamination is labelled. [ADAPTERS.md](ADAPTERS.md) is the
contract for plugging in a tool.

## Status

<!-- status: written by `ibench docs` from the catalog -->
- **13 evaluations can be scored today**, on 12 targets: AI Goat (agent-attack), CASTLE Benchmark (sast), CWE-Bench-Java (sast), Damn Vulnerable LLM Agent (agent-attack), Damn Vulnerable Web Application (dast), OpenSSF CVE Benchmark (sast), OWASP Benchmark (Java) (sast), OWASP Benchmark for Python (sast), OWASP Juice Shop (dast, sast), OWASP PyGoat (sca), Samsung CredData (secrets) and VAmPI (Vulnerable API) (dast). Each is `native` (this harness fetches the target, seals the answer key, runs the tool and scores it) and has at least one tool with an adapter that can reach it.
- **2 more are native, but no tool has an adapter for their mode, or that speaks their interface, yet**: Damn Vulnerable MCP Server (agent-attack) and XBOW validation benchmarks (ctf).
- **46 targets** are pinned in all, in five levels (L0 smoke to L4 expert), each to a commit or an archive SHA-256 ([docs/TARGETS.md](docs/TARGETS.md)). Their 15 `bridge` evaluations (the benchmark's own grader, results imported) and 26 `planned` ones (described, no scorer yet) aren't scored here yet; [docs/ROADMAP.md](docs/ROADMAP.md) lists what each still needs.
- **14 tools**: Bandit, Gitleaks, Insidia Argus, Insidia Lynx, Nuclei, NVIDIA garak, OSV-Scanner, OWASP ZAP, PyRIT, Semgrep CE, Trivy and TruffleHog have adapters; Insidia Taylon and promptfoo are described but have no adapter yet.
<!-- end of status -->

What has been run so far, and against what, is in [docs/RESULTS.md](docs/RESULTS.md).

## Quick start

Needs Python 3.14, [uv](https://docs.astral.sh/uv/), git and Docker (for live
targets). The pinned tool downloads are for Linux x86-64.

```bash
uv sync --extra dev
uv run ibench doctor
uv run ibench validate
uv run ibench list --level L0
uv run ibench tools install --all   # pinned versions, SHA-256 checked, into .cache/tools
uv run ibench tools list
```

Check a tool's adapter once against a folder or URL, without scoring anything:

```bash
uv run ibench check-adapter --tool gitleaks --mode secrets --source /path/to/code
```

Run one tool against one target:

```bash
uv run ibench run --tool bandit --target owasp-benchmark-python --mode sast
uv run ibench run --tool nuclei --target dvwa --mode dast --variant low
uv run ibench run --tool nuclei --target dvwa --mode dast --variant impossible
```

Run a profile (the same plan for every tool; samples use a fixed seed):

```bash
uv run ibench profile smoke --tool semgrep --dry-run
uv run ibench profile smoke --tool semgrep
uv run ibench report
```

Each run writes `results/<run-id>/` with `run.json` (what ran, the pins, the
status, the suite's commit and lock digest), `score.json`, `adjudication.jsonl`
(findings that matched no case, for a person to review), the tool's logs and its
output. A sealed run also keeps `egress.log`, every host its tool reached through the
proxy and every one the proxy refused. A rescore that changes a run's numbers keeps the
old score in `score-history/`.

```bash
uv run ibench scorecard                     # per-tool scorecard and comparison
uv run ibench adjudicate show <run-id>      # findings outside the answer key
uv run ibench adjudicate mark <run-id> 3 --verdict real --by <name> --note "..."
uv run ibench rescore --all                 # apply new decisions to every run
uv run ibench prepare creddata              # a target's own setup step, once
uv run ibench build-check xbow              # build every XBOW task with the pins
uv run ibench clean --images                # list leftovers (killed runs too); --yes removes
```

Sealed runs (the ones to publish), where things are kept, and the local model that
LLM-backed targets need are in [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Layout

```
targets/<id>/      everything about one target: target.yaml (pin, license, level,
                   evaluations), and when it has them its compose file, setup script,
                   transcribed answer list and adjudications.yaml (people's decisions
                   on findings outside the answer key)
tools/<id>/        everything about one tool: tool.yaml (version, modes, adapter
                   commands) and one adapter script per mode, following ADAPTERS.md
tools/common.sh    helpers every adapter sources
models/            the pinned model LLM-backed targets run on
profiles/          smoke, standard, full
src/insidia_bench/       the harness: catalog/ (loading and checking manifests), keys/ (answer
                   keys), setup/ (checkouts, tools, images, the model, the lock file),
                   run/ (views, live targets, isolation, the run pipeline), scoring/,
                   report/, and cli.py
scripts/           maintenance (re-checking the CWE table against MITRE)
tests/             unit, property and adapter tests (offline), and opt-in real runs
docs/              operations, results, and the target list
```

## Development

```bash
uv run pytest                                      # offline; coverage must stay at 80%+
uv run ruff check src tests scripts tools
uv run ruff format --check src tests scripts tools
uv run shellcheck -x -P SCRIPTDIR tools/common.sh tools/*/*.sh targets/*/*.sh
uv run ty check                                    # types: src, scripts, tools
uv run bandit -c pyproject.toml -r src -q
uv run pytest -m integration --no-cov              # real runs: needs Docker and bandit
```

Unit tests replace fetching, Docker and every tool with fakes; the integration tests
run Bandit on OWASP Benchmark Python and start VAmPI for real.

Every pin the suite depends on is listed in `suite.lock.json`: target commits and
archive hashes, tool installs, the model revision, image digests (in the catalog,
Dockerfiles, adapter scripts and the harness itself), the Debian snapshot date and
pip pins. It also pins the digest of every answer key, so a key can't come out
different on another machine. After changing a pin, write the lock file again and
commit it with the change. The status above and [docs/TARGETS.md](docs/TARGETS.md) are written from the
catalog the same way:

```bash
uv run ibench lock            # write suite.lock.json
uv run ibench lock --keys     # also re-pin the answer keys the fetched sources build
uv run ibench lock --check    # fail if it is out of date (CI runs this)
uv run ibench lock --online   # ask upstream whether every pin still resolves
uv run ibench docs            # write the catalog's facts into the docs
uv run ibench docs --check    # fail if they are out of date (CI runs this)
```

CI (`.github/workflows/ci.yml`) runs the checks above (except the real runs),
`ibench validate`, `ibench lock --check`, `ibench docs --check` and pip-audit on
the locked dependencies, on Python 3.14, for every push and pull request. Started
by hand from the Actions tab (Run workflow), it also runs `ibench lock --online`,
checks the CWE families against MITRE's latest CWE release, and does the real runs.

## License

MIT, see [LICENSE](LICENSE). Each target keeps its own license. The suite fetches
targets at run time and doesn't redistribute them.
