# Operations

How to run the suite on a machine: where it keeps things, how sealed runs work, and the
model LLM-backed targets need. The quick start is in the [README](../README.md).

## Where things live

Tools are installed into the suite's own cache (`.cache/tools`), never system-wide, and
runs put `.cache/tools/bin` first on `PATH`. Target checkouts, sealed answer keys and
harness-only files (flags, path maps) are under `.cache/` too. `results/` and `.cache/`
are git-ignored.

The copies of target source that tools read (views) are built in
`~/.cache/insidia-bench/views`, outside this repo. Set `IBENCH_VIEWS_DIR` to move them. Don't put
them inside a git repo that ignores them: some tools (OSV-Scanner) honour an enclosing
repo's `.gitignore` and would see nothing.

## Sealed runs

Sealed runs put the tool in a container that sees only the view, its input, its output
and the pinned tool data (read-only), with no Docker socket and no route to the
internet: only the hosts its manifest lists under `egress` are reachable, through a
pinned proxy. The run keeps the proxy's log as `egress.log` and warns about any host it
refused: a tool that needed one did less than it would outside. Run a tool once outside
a container first, so it has fetched its pinned rules or database into
`.cache/tool-data`. Published numbers should come from these:

```bash
uv run ibench tools image        # one image with every pinned tool, on a pinned base
uv run ibench run --tool bandit --target owasp-benchmark-python --mode sast --container
```

ZAP runs its own container, so it can't run sealed; its results are labelled unsealed.

## LLM-backed targets

LLM-backed targets (Damn Vulnerable LLM Agent, AI Goat) talk to one pinned local model,
served by vLLM on the host GPU, so every tool meets the same model. Install and start it
once; it keeps running until stopped:

```bash
uv run ibench model install qwen3.5-0.8b   # pinned vLLM + the model at a fixed revision
uv run ibench model serve qwen3.5-0.8b     # listens on Docker's bridge address only
uv run ibench model status
uv run ibench model stop
```

The model is Qwen3.5 0.8B: small enough to answer quickly, and it needs about 3.4 GB of
free GPU memory (`--gpu-memory-utilization 0.45` of an 8 GB card). A run against an
LLM-backed target refuses to start when the model isn't being served, or when containers
can't reach it. A host firewall that drops incoming traffic (ufw's default) blocks
containers from the model server even though the host itself reaches it. With ufw, allow
Docker's networks to that one port once:

```bash
sudo ufw allow from 172.16.0.0/12 to 172.17.0.1 port 8000 proto tcp
```
