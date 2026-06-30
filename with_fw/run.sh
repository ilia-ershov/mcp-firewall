#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="$DIR/../mcp-firewall"
exec "$BIN" proxy -- "$BIN" serve "$DIR"
