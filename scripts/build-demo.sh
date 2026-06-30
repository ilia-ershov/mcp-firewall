#!/usr/bin/env bash
# Record actual terminal output, including Ollama's streaming response.
set -euo pipefail
cd "$(dirname "$0")/.."
if ! command -v cargo >/dev/null && [[ -f "$HOME/.cargo/env" ]]; then
    source "$HOME/.cargo/env"
fi
cargo build --locked
unset NO_COLOR BASH_ENV ENV PROMPT_COMMAND
export TERM=xterm-256color SHELL=/bin/sh
expect scripts/session.exp
node scripts/recording.mjs target/session.cast docs/demo.cast
