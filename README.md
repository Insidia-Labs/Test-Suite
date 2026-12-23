# Insidia Labs Test Suite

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

<!-- status: written by `itsuite docs` from the catalog -->
- **46 targets** in five levels (L0 smoke to L4 expert), every one pinned to a commit or an archive SHA-256. The full list is in [docs/TARGETS.md](docs/TARGETS.md).
- **55 evaluations**: 14 `native` (this harness fetches, seals the key, runs and scores), 15 `bridge` (the benchmark's own grader; results are imported) and 26 `planned` (pinned and described, no scorer yet). `itsuite validate` refuses a `native` claim without an answer-key plugin behind it.
- **14 tools**: Bandit, Gitleaks, Insidia Argus, Insidia Lynx, Nuclei, OSV-Scanner, OWASP ZAP, Semgrep CE, Trivy and TruffleHog have adapters; Insidia Taylon, NVIDIA garak, promptfoo and PyRIT are described but have no adapter yet.

Native today: AI Goat (agent-attack), CASTLE Benchmark (sast), CWE-Bench-Java (sast), Damn Vulnerable LLM Agent (agent-attack), Damn Vulnerable MCP Server (agent-attack), Damn Vulnerable Web Application (dast), OpenSSF CVE Benchmark (sast), OWASP Benchmark (Java) (sast), OWASP Benchmark for Python (sast), OWASP Juice Shop (dast, sast), Samsung CredData (secrets), VAmPI (Vulnerable API) (dast) and XBOW validation benchmarks (ctf).
<!-- end of status -->

What has been run so far, and against what, is in [docs/RESULTS.md](docs/RESULTS.md).

## Quick start

Needs Python 3.14, [uv](https://docs.astral.sh/uv/), git and Docker (for live
targets). The pinned tool downloads are for Linux x86-64.

```bash
uv sync --extra dev
uv run itsuite doctor
uv run itsuite validate
uv run itsuite list --level L0
uv run itsuite tools install --all   # pinned versions, SHA-256 checked, into .cache/tools
uv run itsuite tools list
```

Check a tool's adapter once against a folder or URL, without scoring anything:

```bash
uv run itsuite check-adapter --tool gitleaks --mode secrets --source /path/to/code
```

Run one tool against one target:

```bash
uv run itsuite run --tool bandit --target owasp-benchmark-python --mode sast
uv run itsuite run --tool nuclei --target dvwa --mode dast --variant low
uv run itsuite run --tool nuclei --target dvwa --mode dast --variant impossible
```

Run a profile (the same plan for every tool; samples use a fixed seed):

```bash
uv run itsuite profile smoke --tool semgrep --dry-run
uv run itsuite profile smoke --tool semgrep
uv run itsuite report
```

Each run writes `results/<run-id>/` with `run.json` (what ran, the pins, the
status), `score.json`, `adjudication.jsonl` (findings that matched no case, for a
person to review), the tool's logs and its output.

```bash
uv run itsuite scorecard                     # per-tool scorecard and comparison
uv run itsuite adjudicate show <run-id>      # findings outside the answer key
uv run itsuite adjudicate mark <run-id> 3 --verdict real --by <name> --note "..."
uv run itsuite rescore --all                 # apply new decisions to every run
uv run itsuite prepare creddata              # a target's own setup step, once
uv run itsuite build-check xbow              # build every XBOW task with the pins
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
src/itsuite/       the harness: catalog/ (loading and checking manifests), keys/ (answer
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
pip pins. After changing a pin, write the lock file again and commit it with the
change. The status above and [docs/TARGETS.md](docs/TARGETS.md) are written from the
catalog the same way:

```bash
uv run itsuite lock            # write suite.lock.json
uv run itsuite lock --check    # fail if it is out of date (CI runs this)
uv run itsuite lock --online   # ask upstream whether every pin still resolves
uv run itsuite docs            # write the catalog's facts into the docs
uv run itsuite docs --check    # fail if they are out of date (CI runs this)
```

CI (`.github/workflows/ci.yml`) runs the checks above (except the real runs),
`itsuite validate`, `itsuite lock --check`, `itsuite docs --check` and pip-audit on
the locked dependencies, on Python 3.14, for every push and pull request. Started
by hand from the Actions tab (Run workflow), it also runs `itsuite lock --online`,
checks the CWE families against MITRE's latest CWE release, and does the real runs.

## License

MIT, see [LICENSE](LICENSE). Each target keeps its own license. The suite fetches
targets at run time and doesn't redistribute them.
