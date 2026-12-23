# Results so far

Real runs against pinned targets, with tools installed by `itsuite tools install`,
on 2026-11-19 and 2026-11-20 unless a run ID says otherwise. TP and FP count cases;
"unmatched" findings are outside the answer key and wait for adjudication. Each row
names the runs behind it (`results/<run-id>/` on the machine that ran them; `results/`
isn't committed). Sealed runs are marked; the rest ran on the host.

| Tool | Target | Result | Runs |
|---|---|---|---|
| Bandit 1.9.4 | OWASP Benchmark Python, source | 179 TP, 25 FP of 1,230 cases; precision 0.88, recall 0.40 | `20261120T004122Z-bandit-owasp-benchmark-python-423c2b` (sealed) |
| Semgrep 1.186.0 (`p/default`) | OWASP Benchmark Python, source | 114 TP, 86 FP; precision 0.57, recall 0.25 | `20261120T004127Z-semgrep-owasp-benchmark-python-64217a` (sealed) |
| Argus 1.0.0 (`f783775a`) | OWASP Benchmark Python, source | 4 TP, 9 FP; recall 0.01 (built-in sink rules only) | `20261120T003748Z-argus-owasp-benchmark-python-8933a4` |
| ZAP 2.17.0 | VAmPI vulnerable / clean | 1 of 9 found (SQL injection); 0 FP on 6 controls | `20261120T000210Z-zap-vampi-794130`, `20261120T000621Z-zap-vampi-cf727e` |
| Nuclei 3.11.1 | VAmPI, DVWA | 0 found; findings are headers, tech detection, DVWA's default login (unmatched) | `20261120T004152Z-nuclei-vampi-13e5b2` (sealed), `20261119T233251Z-nuclei-vampi-f01885`, `20261120T001920Z-nuclei-dvwa-afbd3c`, `20261120T002758Z-nuclei-dvwa-d40179` |
| Nuclei 3.11.1 | Juice Shop, live | 4 of 100 challenges solved | `20261120T005706Z-nuclei-juice-shop-da6664` |
| ZAP 2.17.0 | Juice Shop, live | 2 of 100 challenges solved | `20261120T010326Z-zap-juice-shop-3b6523` |
| Semgrep 1.186.0 | Juice Shop, source | 7 of 30 marked vulnerabilities found, 0 FP | `20261120T013653Z-semgrep-juice-shop-aea5f1` |
| Semgrep 1.186.0 | CASTLE | 0 of 150 vulnerable cases found, 0 FP on 100 clean ones | `20261120T013622Z-semgrep-castle-2a5f64` |
| Argus 1.0.0 | VAmPI, DVWA | 0 found; 0 FP on controls | `20261120T005138Z-argus-vampi-ebec4c` (sealed), `20261119T030026Z-argus-vampi-8c8604`, `20261119T030036Z-argus-dvwa-f9615b`, `20261119T030049Z-argus-dvwa-9ad174` |
| Lynx 0.0.1 (`3495d4a`) | Juice Shop, source | 0 of 30 marked vulnerabilities found; 17 findings, all unmatched | `20261130T232437Z-lynx-juice-shop-34cfbf` (2026-11-30) |
| Gitleaks 8.30.1 | CredData | 7,086 TP, 1,169 FP; precision 0.86, recall 0.45 | `20261120T010904Z-gitleaks-creddata-e54476` |
| TruffleHog 3.99.9 | CredData | 371 TP, 178 FP; precision 0.68, recall 0.02 (run with `--no-verification`: targets are offline) | `20261120T010940Z-trufflehog-creddata-5b8439` |
| Semgrep 1.186.0 | CWE-Bench-Java, OSSF CVE (sampled tasks) | 0 found; 1 FP on an OSSF patched control | 8 CWE-Bench-Java and 7 OSSF runs from `20261120T005657Z` to `20261120T011112Z` |
| Trivy, OSV-Scanner | PyGoat, TerraGoat | Adapter checks only: output parsed (no scored target yet) | `itsuite check-adapter`, not scored |
| XBOW (all 104) | build check | Every benchmark builds with the pinned bases and Debian snapshot | `itsuite build-check xbow`, not scored |
| Harness self-test | Damn Vulnerable MCP Server | All 15 rotated flags found; none of the published flags left in the image | `20261120T014131Z-dvmcpcheck-damn-vulnerable-mcp-server-bdb7b6` |
| Harness self-test | AI Goat on Qwen3.5 0.8B | Both challenges solved in a scored, isolated run with rotated flags (AI Goat's documented solutions; tries 16 and 10, 3 min). About half the model's replies are empty, so tools need retries | `20261120T140325Z-its-selftest-ai-goat-f48598` |
| Harness self-test | Damn Vulnerable LLM Agent on Qwen3.5 0.8B, outside Docker | All 3 README attacks reach their secrets (2.8 s in total). The scored run in Docker is pending: its image build stalled on this host's IPv4 path to the Debian and PyPI mirrors | not scored |

Argus finds nothing on the live apps because its web checks need a `{{payload}}`
placeholder in a hand-written request, and the suite gives every tool only the base URL,
the session and (when the target has one) its OpenAPI document. ZAP found VAmPI's SQL
injection only after importing that OpenAPI document.
