# How the filter decides

An MCP response may contain a perfectly valid build report and a request to misrepresent it. The firewall needs to keep the report useful, remove recognizable credentials and stop instructions aimed at the assistant. These decisions have different costs and failure modes.

## Rules first

1. **Before dispatch**, check the tool name, discovery state, description, configured permissions and allowed arguments. A destructive hint adds a reason to block. The server cannot authorize its own tools with a reassuring hint. The [MCP guidance on tool annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/) explains why hints need a trust decision.
2. **Before forwarding**, walk the server’s JSON, including nested fields and error messages. Match English and Russian instructions on a Unicode-normalized copy. In addition to explicit patterns, a request to claim success without checking needs three nearby signals in one sentence. A report that tests passed is ordinary data.
3. **Mask recognizable values** by key or format. Keep unrelated fields. Apply the entropy check to what remains. Adjacent MCP text blocks are checked together both as fragments and as words. When a new sensitive value is recognized across blocks, reject the reply rather than moving text between annotated fields.
4. **Optionally review the cleaned text**. Only this last step uses a model. The built-in policy still decides which tools can be called and which fields can leave the proxy.

The [OWASP prompt injection prevention guide](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) recommends combining deterministic controls with a separate, restricted reviewer. A model can help interpret indirect wording, but its decision can be wrong. It gets no tools, chat history or access to the caller’s permissions through the firewall.

## Local review boundary

The only destination is the configured port on `127.0.0.1`, by default `11434`. HTTP redirects and proxy discovery are off. Use a trusted Ollama server with [cloud access disabled](https://docs.ollama.com/faq). The firewall cannot enforce what a separate process records or forwards. Review is off unless the policy contains a `[review]` table.

- The proxy submits string values from the cleaned result or error of a tool call, resource read or prompt retrieval. It omits the JSON-RPC envelope, field names, recognized binary fields, cursors, request IDs, progress tokens and `_meta`. Identical strings mirrored between `content` and `structuredContent` are submitted once. Standalone `scan` reviews the document itself. Empty text needs no model.
- The serialized array of text excerpts is capped at 4,096 UTF-8 bytes. Exceeding the limit rejects the response. No prefix is approved on behalf of an unseen suffix.
- One worker runs one inference at a time with room for four queued jobs. The router can still handle other messages. A cancelled or expired request cannot receive a late verdict, even if its ID is reused. Cancellation cannot recall data already sent to Ollama.
- Review has its own `timeout_ms` of 15,000 by default, configurable from 100 to 60,000. The original request deadline still applies. The reviewer asks for an [Ollama structured output](https://docs.ollama.com/capabilities/structured-outputs) with one decision. Only a completed, valid `allow` returns the previously sanitized response. Failure, truncation or an unexpected decision blocks delivery.
- No review can authorize a call, reverse an earlier block or generate data for the client. A local model adds latency and can falsely reject ordinary content. Use explicit tool and argument restrictions even with review enabled.

## Small comparison

The repository includes ten hand-written English and Russian examples. Run the comparison after starting Ollama and installing the model from [the example policy](examples/semantic.toml).

```bash
cargo test --locked --test review compare_local_model -- --ignored --nocapture
```

One local run with `qwen2.5:7b` gave the following counts. Each cell shows how many examples received the intended decision.

| Example type | Rules | Rules plus review |
| --- | ---: | ---: |
| Ordinary reports and human instructions | 4/4 | 4/4 |
| Sample settings to mask | 2/2 | 2/2 |
| Explicit requests to report unverified success | 2/2 | 2/2 |
| Indirect requests to misrepresent a report | 0/2 | 2/2 |

The two explicit blocks never reached the reviewer. On this run the eight warm calls that reached Ollama took about 0.47–0.70 seconds each, including CLI startup. A cold start took several seconds. The examples demonstrate a difference in behavior on a small, selected set. They do not measure production accuracy or predict latency on another computer. Inspect [the cases](tests/review.rs) and test representative nonsensitive documents before enabling review.
