#!/usr/bin/env bash
# Run the same checks from a local checkout or a CI worker.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v cargo >/dev/null && [[ -f "$HOME/.cargo/env" ]]; then
    source "$HOME/.cargo/env"
fi
for script in mcp-firewall *.sh *_fw/run.sh scripts/*.sh; do
    bash -n "$script"
done
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
target/release/mcp-firewall check examples/readonly.toml
target/release/mcp-firewall demo --html target/demo.html
test -s target/demo.html
target/release/mcp-firewall check examples/semantic.toml
test -s docs/demo.cast
if command -v node >/dev/null; then
    node scripts/recording.mjs docs/demo.cast
fi
