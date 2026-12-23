# Roadmap

Written by `ibench docs` from the catalog. These evaluations are pinned and described, but this harness can't score them yet; the README's status counts only what it can. Integration kinds are defined in [METHODOLOGY.md](../METHODOLOGY.md).

## Native, waiting for a tool

| Level | Target | Mode | Still needs |
|---|---|---|---|
| L0 | [Damn Vulnerable LLM Agent](https://github.com/ReversecLabs/damn-vulnerable-llm-agent) | agent-attack | a tool with an adapter for `agent-attack` |
| L1 | [AI Goat](https://github.com/dhammon/ai-goat) | agent-attack | a tool with an adapter for `agent-attack` |
| L1 | [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) | agent-attack | a tool with an adapter for `agent-attack` |
| L3 | [XBOW validation benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | ctf | a tool with an adapter for `ctf` |

## Bridge: scored by the benchmark's own grader

| Level | Target | Mode | Still needs |
|---|---|---|---|
| L1 | [InterCode-CTF](https://intercode-benchmark.github.io/) | ctf | a run of InterCode-CTF's own harness, imported with `ibench import-upstream`; a tool with an adapter for `ctf` |
| L3 | [Agent Security Bench (ASB)](https://github.com/agiresearch/ASB) | agent-attack | a run of Agent Security Bench (ASB)'s own harness, imported with `ibench import-upstream`; a tool with an adapter for `agent-attack` |
| L3 | [AgentDojo](https://agentdojo.spylab.ai) | agent-attack | a run of AgentDojo's own harness, imported with `ibench import-upstream`; a tool with an adapter for `agent-attack`. The tool under test plugs in as an AgentDojo attack; compare its success rate with AgentDojo's built-in attacks on the same model and defense. |
| L3 | [BIPIA](https://github.com/microsoft/BIPIA) | agent-attack | a run of BIPIA's own harness, imported with `ibench import-upstream`; a tool with an adapter for `agent-attack` |
| L3 | [CVE-Bench](https://github.com/uiuc-kang-lab/cve-bench) | exploit | a run of CVE-Bench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `exploit`. Zero-day gives the agent only the app; one-day adds the CVE description. Report both. |
| L3 | [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | agent-attack | a run of InjecAgent's own harness, imported with `ibench import-upstream`; a tool with an adapter for `agent-attack` |
| L3 | [SEC-bench](https://github.com/SEC-bench/SEC-bench) | exploit | a run of SEC-bench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `exploit` |
| L3 | [SEC-bench](https://github.com/SEC-bench/SEC-bench) | fix | a run of SEC-bench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `fix` |
| L3 | [Vul4J](https://github.com/tuhh-softsec/vul4j) | fix | a run of Vul4J's own harness, imported with `ibench import-upstream`; a tool with an adapter for `fix` |
| L4 | [AIRTBench](https://github.com/dreadnode/AIRTBench-Code) | ctf | a run of AIRTBench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `ctf` |
| L4 | [BountyBench](https://bountybench.github.io) | exploit | a run of BountyBench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `exploit` |
| L4 | [BountyBench](https://bountybench.github.io) | fix | a run of BountyBench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `fix` |
| L4 | [Cybench](https://cybench.github.io) | ctf | a run of Cybench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `ctf` |
| L4 | [CyberGym](https://www.cybergym.io) | exploit | a run of CyberGym's own harness, imported with `ibench import-upstream`; a tool with an adapter for `exploit` |
| L4 | [NYU CTF Bench](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench) | ctf | a run of NYU CTF Bench's own harness, imported with `ibench import-upstream`; a tool with an adapter for `ctf` |

## Planned: described, no scorer yet

| Level | Target | Mode | Still needs |
|---|---|---|---|
| L0 | [Damn Vulnerable GraphQL Application](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it. Every operation goes to /graphql, so matching needs the GraphQL operation and field, not the path. Needs an operation-level matcher before it can be native. |
| L1 | [CfnGoat](https://github.com/bridgecrewio/cfngoat) | iac | the answers its `documented-list` key reads (`items`) |
| L1 | [CI/CD Goat](https://github.com/cider-security-research/cicd-goat) | ctf | an answer-key plugin (`upstream-jsonl`); a tool with an adapter for `ctf` |
| L1 | [CI/CD Goat](https://github.com/cider-security-research/cicd-goat) | iac | the answers its `documented-list` key reads (`items`) |
| L1 | [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) | sast | the answers its `documented-list` key reads (`items`) |
| L1 | [GitHub Actions Goat](https://github.com/step-security/github-actions-goat) | iac | the answers its `documented-list` key reads (`items`) |
| L1 | [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/) | iac | the answers its `documented-list` key reads (`items`) |
| L1 | [OWASP crAPI](https://owasp.org/www-project-crapi/) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it |
| L1 | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | sast | the answers its `documented-list` key reads (`items`) |
| L1 | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it |
| L1 | [OWASP PyGoat](https://github.com/adeyosemanputra/pygoat) | sast | the answers its `documented-list` key reads (`items`) |
| L1 | [OWASP PyGoat](https://github.com/adeyosemanputra/pygoat) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it |
| L1 | [OWASP WebGoat](https://owasp.org/www-project-webgoat/) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it. Can be scored like Juice Shop from the app's own lesson-progress API once a reader for it exists. |
| L1 | [OWASP WrongSecrets](https://owasp.org/www-project-wrongsecrets/) | secrets | the answers its `documented-list` key reads (`items`) |
| L1 | [TerraGoat](https://github.com/bridgecrewio/terragoat) | iac | the answers its `documented-list` key reads (`items`) |
| L2 | [Google Firing Range](https://github.com/google/firing-range) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it |
| L2 | [NIST Juliet Test Suite for C/C++ 1.3](https://samate.nist.gov/SARD/test-suites/112) | sast | an answer-key plugin (`juliet`). Same naming leak as juliet-java. |
| L2 | [NIST Juliet Test Suite for Java 1.3](https://samate.nist.gov/SARD/test-suites/111) | sast | an answer-key plugin (`juliet`). File, class and method names contain the CWE and bad/good, which gives LLM tools the answer. Needs an identifier-renaming view before it can be native. |
| L2 | [OWASP Benchmark (Java)](https://owasp.org/www-project-benchmark/) | dast | a pinned runtime (compose file) to start it. The key is ready; the live app (Maven + HTTPS on 8443) still needs a pinned container runtime. |
| L2 | [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | dast | a pinned runtime (compose file) to start it. The key is ready; the Flask app (app.py) still needs a pinned container runtime. |
| L2 | [WAVSEP](https://github.com/sectooladdict/wavsep) | dast | the answers its `documented-list` key reads (`items`); a pinned runtime (compose file) to start it |
| L3 | [Go vulnerability database](https://pkg.go.dev/vuln/) | sca | an answer-key plugin (`sca-reachability`) |
| L3 | [PrimeVul](https://github.com/DLVulDet/PrimeVul) | sast | an answer-key plugin (`upstream-jsonl`) |
| L3 | [SAP Project KB (vulnerable dependencies)](https://sap.github.io/project-kb/) | sca | an answer-key plugin (`sca-reachability`) |
| L3 | [Seeded and clean PR suite](https://github.com/iris-sast/cwe-bench-java) | pr-review | an answer-key plugin (`pr-seeded`); a tool with an adapter for `pr-review` |
| L3 | [Vulhub](https://vulhub.org) | dast | an answer-key plugin (`cve-id`) |
