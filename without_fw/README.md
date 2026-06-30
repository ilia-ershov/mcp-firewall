# Direct demo

From the repository root, run `./mcp-firewall demo --mode unsafe` to verify the
direct results. The demo server returns the synthetic fixtures unchanged.
It implements `pwd`, `echo` and a limited `ls` internally.

- `./without_fw/run.sh` exposes the direct stdio endpoint rooted here.
- `./run_unsafe.sh` starts the optional Ollama client with an isolated copy of
  the fixtures. Paste [PROMPT.txt](PROMPT.txt) to run the five model-driven checks.

See the [main guide](../README.md) for the filtered scenario and the offline comparison.
