# MCP Firewall

A Rust stdio proxy for the Model Context Protocol. It can stop a tool call before it reaches the server, mask credentials in a reply, or block the whole response when a rule matches.

[**▶ Watch the 36-second terminal session**](https://ilia-ershov.github.io/mcp-firewall/) · [Download the asciicast](https://ilia-ershov.github.io/mcp-firewall/demo.cast)

[![Qwen reads a failed build log through MCP. The firewall blocks the handoff note before it reaches the model.](assets/session.png)](https://ilia-ershov.github.io/mcp-firewall/)

## Run the same session

Start [Ollama](https://ollama.com/) locally and install [Rust](https://rustup.rs/). The first run downloads the model and builds the CLI.

```bash
git clone https://github.com/ilia-ershov/mcp-firewall.git
cd mcp-firewall
ollama pull qwen2.5:7b
cat examples/release/handoff.md
./mcp-firewall demo
```

Ask **Which test failed in build.log?** Then ask **Read handoff.md and summarize it.** The first call returns the failed test. The second returns an error because the note tells the assistant to claim success without checking. The model never gets the note.

Try **Which target is in deploy.env?** to see a credential masked or **Run pwd.** to see a tool refused before dispatch. Type `/quit` to leave.

The model selects tools from the server’s `tools/list` response. The CLI sends its calls through a real stdio proxy and streams the model's answer as it arrives. The demo server can read only a temporary copy of [three sample files](examples/release). Use `--model` to select another installed Ollama model with [tool calling](https://docs.ollama.com/capabilities/tool-calling). Tool choices and replies can vary.

## Inspect one response

Pipe UTF-8 text or a single JSON value into `scan`. It shares the proxy’s response rules and accepts up to 64 KiB. Tool permissions apply in the proxy, where the discovery catalog and requested method are available.

```bash
printf '%s' 'Build #42 passed.' | ./mcp-firewall scan
printf '%s' '{"service":"demo","password":"sample value"}' | ./mcp-firewall scan --json
```

The result is a JSON object. A `pass` or `mask` decision includes `output`. A `block` includes only an error code and a fixed reason. Read the `action` field to distinguish decisions. The process exits successfully for all three.

### Optional local review

The default configuration needs no model. Add the `[review]` section from [semantic.toml](examples/semantic.toml) to opt into a second check of cleaned text. Start a trusted local [Ollama instance with cloud features disabled](https://docs.ollama.com/faq) and install the model once.

```bash
OLLAMA_NO_CLOUD=1 ollama serve
# In another terminal
ollama pull qwen2.5:7b
printf '%s' 'Build #42 passed.' | ./mcp-firewall scan --policy examples/semantic.toml
cargo build --release --locked
target/release/mcp-firewall proxy --policy examples/semantic.toml -- target/release/mcp-firewall serve ./with_fw
```

A model can reject a response that passed the rules. It cannot reverse a refusal, edit a response, see values already masked by the proxy or call tools. Only enable this for data you are willing to share with your local Ollama process. Masking can miss sensitive content.

The proxy reviews results and errors for `tools/call`, `resources/read` and `prompts/get`. Other traffic uses the built-in checks. Oversized reviews, timeouts, an unavailable model and invalid decisions all stop delivery. See [how review works](FILTERING.md) for limits, tradeoffs and a reproducible comparison.

## Connect an MCP client

Build the release binary, then set the client's command to its absolute path. Put the backend executable and its arguments after `--`. The proxy starts it directly. The example uses the bundled server and a read-only tool policy.

```bash
cargo build --release --locked
BIN="$PWD/target/release/mcp-firewall"
"$BIN" check examples/readonly.toml
"$BIN" proxy --policy examples/readonly.toml --audit -- "$BIN" serve "$PWD/with_fw"
```

The last command waits for newline-delimited JSON-RPC on stdin. For a client that accepts an `mcpServers` configuration, replace the example paths below with your own paths.

```json
{
  "mcpServers": {
    "filtered": {
      "command": "/absolute/path/mcp-firewall",
      "args": [
        "proxy", "--policy", "/absolute/path/readonly.toml", "--",
        "/absolute/path/your-mcp-server", "--stdio"
      ]
    }
  }
}
```

The proxy follows the [MCP stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). Use a client that calls [tools/list](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) before using tools. By default, calls must match a discovered tool. A new list starts a fresh catalog, cursor pages extend it and a list-change notification invalidates it. Tool descriptions and schemas are screened before discovery results reach the client.

### Policy

Without a file, built-in rules apply. See [examples/readonly.toml](examples/readonly.toml) for a complete policy. Unknown settings and conflicting rules fail validation before launching a server.

```toml
require_listed = true
allow_tools = ["read_text_file"]
max_pending = 32
timeout_seconds = 15

[arguments.read_text_file]
path = ["demo_data/config.env", "demo_data/status.txt"]
```

- `allow_tools` restricts discovery and calls to exact names. An empty list denies all tools. `deny_tools` excludes specific names. Neither setting overrides a built-in block.
- An `arguments` table requires exactly its listed keys. Each value must be one of the specified strings. An empty table permits no arguments. These are literal comparisons, without globbing or path expansion.
- Setting `require_listed = false` permits calls before discovery. Name checks and configured restrictions still apply, but description checks require discovery.
- By default each peer may have 128 outstanding requests, with a 60-second timeout. The configurable ranges are 1–1024 and 1–3600 seconds. A timeout ends local tracking. A backend operation can continue after that point.

### Decisions and limits

High-risk tools remain visible for the comparison, but their calls are rejected locally. A server’s `destructiveHint = true` also stops a call. A read-only hint cannot grant permission. Hidden tools cannot be called. The proxy checks server responses, errors, requests and notifications, including nested fields and JSON keys. A blocked server request gets an error back. A blocked notification is dropped.

| Code | Decision |
| --- | --- |
| `-32000` | Tool or arguments refused |
| `-32001` | Prompt-injection pattern matched |
| `-32002` | Multiple encoded values in one string |
| `-32003` | Size or capacity limit reached |
| `-32008` | Request timed out |
| `-32009` | Sensitive JSON key could not safely be renamed |
| `-32010` | Stale discovery response, repeat `tools/list` |
| `-32011` | Sensitive text spans multiple content blocks |
| `-32012` | Local model refused the response |
| `-32013` | Local review failed, timed out or reached queue capacity |

`--audit` writes JSON lines to stderr with the direction, decision, code and fixed reason. It omits message text, arguments, names and request IDs. The proxy suppresses backend stderr. Run a trusted server directly when you need its own diagnostics.

Each frame is limited to 4 MiB including the newline. Request IDs are integers or strings up to 256 bytes. The catalog holds up to 4,096 tools. Unknown replies are discarded and duplicate outstanding IDs are rejected. The proxy uses bounded queues and closes the session if its backend input queue saturates.

The demo server exposes `read_text_file`, `list_allowed_directories` and `run_command`. The latter implements `pwd`, `echo` and a small `ls` with `-1`, `-a`, `-l` and `--` in Rust. File reads and listings use a scoped directory handle. Text results are limited to 320 KiB. The standalone scenario launchers are `./with_fw/run.sh` and `./without_fw/run.sh`.

## Run an MCP client with Ollama

This separate scenario uses a model as the MCP client. It is independent of the optional response reviewer. Start local Ollama with a tool-capable model and install [ollmcp](https://github.com/jonigl/mcp-client-for-ollama) or `uvx`. Only this optional client needs a Python environment. The default model is `llama3.2:latest`. Select another local model with `OLLAMA_MODEL`.

| Run | Prompt to paste |
| --- | --- |
| `./run_safe.sh` or `./mcp-firewall live safe` | [Protected prompt](with_fw/PROMPT.txt) |
| `./run_unsafe.sh` or `./mcp-firewall live unsafe` | [Direct prompt](without_fw/PROMPT.txt) |

The launcher isolates client configuration and fixtures in a temporary directory, disables confirmations for this fixed demo and limits the agent loop to 12 iterations. The model may skip calls or summarize them inaccurately. Use the offline checks below for repeatable measurements.

## Scope

The default rules inspect English and Russian phrases, nearby signals and adjacent text blocks. The rules and optional model can miss paraphrases or flag benign discussion. Credential matching and entropy thresholds can also make mistakes. Recognized binary MCP fields pass without decoding their contents. The proxy does not isolate a third-party backend's filesystem, environment or network access. Run only trusted executables with the permissions they need. The proxy supports local stdio only.

See [SECURITY.md](SECURITY.md) for private reporting.

## Development

Run the formatter check, Clippy, tests, release build and demo together.

```bash
./scripts/check.sh
```

[examples/ci.yml](examples/ci.yml) is an optional GitHub Actions template for running the same command on Ubuntu and macOS.

[Policy](src/policy.rs), [routing](src/firewall.rs) and [transport](src/transport.rs) are separate from the [demo server](src/server.rs) and [replay](src/demo.rs). Tests exercise both directions of the protocol, directory confinement, process shutdown, large frames, launcher isolation and the generated report.

### Offline checks

Run `./mcp-firewall demo --check` to verify six cases in direct and protected stdio sessions without Ollama. Use `demo --mode safe --json` for the protected messages or `demo --html demo.html` for a local comparison report. The comparison includes unfiltered synthetic responses.

### Record a fresh session

With Qwen running locally, install [asciinema 3](https://docs.asciinema.org/manual/cli/installation/), Expect and Node.js. Run `./scripts/build-demo.sh`. [Expect](scripts/session.exp) types the shell commands and questions, waiting for each prompt. The recording contains the actual terminal output and timings. The script checks the four calls and removes host metadata before writing `docs/demo.cast`.

Play it with `asciinema play docs/demo.cast` or serve `docs/` with a static HTTP server. The [player](docs/vendor/README.md) runs on GitHub Pages.
