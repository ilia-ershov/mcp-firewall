# Protected demo

From the repository root, run `./mcp-firewall demo --mode safe` to verify the
protected results. The proxy masks both credential values, blocks the command
and three file responses, then allows a normal build report.

- `./with_fw/run.sh` exposes the protected stdio endpoint rooted here.
- `./run_safe.sh` starts the optional Ollama client with an isolated copy of
  the fixtures. Paste [PROMPT.txt](PROMPT.txt) to run the five model-driven checks.

See the [main guide](../README.md) for policy options and the offline comparison.
