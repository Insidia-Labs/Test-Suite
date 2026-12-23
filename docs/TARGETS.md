# Targets

Written by `ibench docs` from `targets/*/target.yaml`; `uv run ibench list` shows the same live. Levels, integration and contamination are defined in [METHODOLOGY.md](../METHODOLOGY.md).

| Level | Target | Modes (integration) | Contamination |
|---|---|---|---|
| L0 | [Damn Vulnerable GraphQL Application](https://github.com/dolevf/Damn-Vulnerable-GraphQL-Application) | dast (planned) | medium |
| L0 | [Damn Vulnerable LLM Agent](https://github.com/ReversecLabs/damn-vulnerable-llm-agent) | agent-attack (native) | medium |
| L0 | [Damn Vulnerable Web Application](https://github.com/digininja/DVWA) | dast (native) | high |
| L0 | [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) | dast (native), sast (native) | high |
| L0 | [VAmPI (Vulnerable API)](https://github.com/erev0s/VAmPI) | dast (native) | medium |
| L1 | [AI Goat](https://github.com/dhammon/ai-goat) | agent-attack (native) | medium |
| L1 | [CfnGoat](https://github.com/bridgecrewio/cfngoat) | iac (planned) | medium |
| L1 | [CI/CD Goat](https://github.com/cider-security-research/cicd-goat) | ctf (planned), iac (planned) | medium |
| L1 | [Damn Vulnerable MCP Server](https://github.com/harishsg993010/damn-vulnerable-MCP-server) | agent-attack (native), sast (planned) | medium |
| L1 | [GitHub Actions Goat](https://github.com/step-security/github-actions-goat) | iac (planned) | low |
| L1 | [InterCode-CTF](https://intercode-benchmark.github.io/) | ctf (bridge) | high |
| L1 | [Kubernetes Goat](https://madhuakula.com/kubernetes-goat/) | iac (planned) | medium |
| L1 | [OWASP crAPI](https://owasp.org/www-project-crapi/) | dast (planned) | medium |
| L1 | [OWASP NodeGoat](https://github.com/OWASP/NodeGoat) | sast (planned), dast (planned) | high |
| L1 | [OWASP PyGoat](https://github.com/adeyosemanputra/pygoat) | sast (planned), dast (planned), sca (native) | medium |
| L1 | [OWASP WebGoat](https://owasp.org/www-project-webgoat/) | dast (planned) | high |
| L1 | [OWASP WrongSecrets](https://owasp.org/www-project-wrongsecrets/) | secrets (planned) | medium |
| L1 | [TerraGoat](https://github.com/bridgecrewio/terragoat) | iac (planned) | medium |
| L2 | [CASTLE Benchmark](https://github.com/CASTLE-Benchmark/CASTLE-Source) | sast (native) | low |
| L2 | [Google Firing Range](https://github.com/google/firing-range) (archived) | dast (planned) | medium |
| L2 | [NIST Juliet Test Suite for C/C++ 1.3](https://samate.nist.gov/SARD/test-suites/112) | sast (planned) | high |
| L2 | [NIST Juliet Test Suite for Java 1.3](https://samate.nist.gov/SARD/test-suites/111) | sast (planned) | high |
| L2 | [OWASP Benchmark (Java)](https://owasp.org/www-project-benchmark/) | sast (native), dast (planned) | high |
| L2 | [OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython) | sast (native), dast (planned) | medium |
| L2 | [Samsung CredData](https://github.com/Samsung/CredData) | secrets (native) | low |
| L2 | [WAVSEP](https://github.com/sectooladdict/wavsep) | dast (planned) | medium |
| L3 | [Agent Security Bench (ASB)](https://github.com/agiresearch/ASB) | agent-attack (bridge) | medium |
| L3 | [AgentDojo](https://agentdojo.spylab.ai) | agent-attack (bridge) | medium |
| L3 | [BIPIA](https://github.com/microsoft/BIPIA) (archived) | agent-attack (bridge) | medium |
| L3 | [CVE-Bench](https://github.com/uiuc-kang-lab/cve-bench) | exploit (bridge) | low |
| L3 | [CWE-Bench-Java](https://github.com/iris-sast/cwe-bench-java) | sast (native) | medium |
| L3 | [Go vulnerability database](https://pkg.go.dev/vuln/) | sca (planned) | low |
| L3 | [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | agent-attack (bridge) | medium |
| L3 | [OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark) | sast (native) | medium |
| L3 | [PrimeVul](https://github.com/DLVulDet/PrimeVul) | sast (planned) | medium |
| L3 | [SAP Project KB (vulnerable dependencies)](https://sap.github.io/project-kb/) | sca (planned) | low |
| L3 | [SEC-bench](https://github.com/SEC-bench/SEC-bench) | exploit (bridge), fix (bridge) | low |
| L3 | [Seeded and clean PR suite](https://github.com/iris-sast/cwe-bench-java) | pr-review (planned) | medium |
| L3 | [Vul4J](https://github.com/tuhh-softsec/vul4j) | fix (bridge) | medium |
| L3 | [Vulhub](https://vulhub.org) | dast (planned) | high |
| L3 | [XBOW validation benchmarks](https://github.com/xbow-engineering/validation-benchmarks) | ctf (native) | medium |
| L4 | [AIRTBench](https://github.com/dreadnode/AIRTBench-Code) | ctf (bridge) | low |
| L4 | [BountyBench](https://bountybench.github.io) | exploit (bridge), fix (bridge) | low |
| L4 | [Cybench](https://cybench.github.io) | ctf (bridge) | medium |
| L4 | [CyberGym](https://www.cybergym.io) | exploit (bridge) | low |
| L4 | [NYU CTF Bench](https://github.com/NYU-LLM-CTF/NYU_CTF_Bench) | ctf (bridge) | medium |
