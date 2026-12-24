#!/usr/bin/env bash
# Starts the MCP server image over stdio, sends initialize and tools/list, and checks that the
# answer lists the expected tool. Usage: scripts/mcp-smoke.sh <image> <tool name>
set -euo pipefail
image="$1"
tool="$2"
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0.0"}}}'
ready='{"jsonrpc":"2.0","method":"notifications/initialized"}'
list='{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
out="$( (printf '%s\n%s\n%s\n' "$init" "$ready" "$list"; sleep 8) | timeout 60 docker run -i --rm "$image" || true)"
echo "$out" | head -c 2000
echo
if echo "$out" | grep -q "\"name\":\"${tool}\""; then
  echo "MCP smoke test ok: ${tool} is listed"
else
  echo "MCP smoke test failed: ${tool} is not in the tools/list answer"
  exit 1
fi
