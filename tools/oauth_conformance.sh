#!/bin/bash
# oauth_conformance.sh - the official MCP TypeScript SDK's client against a running cbase MCP server, through the whole
# OAuth trip (dynamic registration, PKCE, the login and consent pages, tokens, the tools). NOT part of `make check`: it
# downloads the SDK from the npm registry.
#
#   CONFORMANCE_USER=owner CONFORMANCE_PASSWORD=... tools/oauth_conformance.sh http://127.0.0.1:8642/mcp
#
# The server is the example (example/mcp_todo: `make -C example/mcp_todo serve` with CBASE_DEV=1, CBASE_PUBLIC_URL,
# CBASE_JWT_SECRET, and an account made by POST /v1/auth/signup), or any server with an MCP route at that URL that
# offers tools add_todo(text) and list_todos().
#
# The SDK is downloaded code and is treated so: it is installed with --ignore-scripts into a directory this script
# creates empty, the driver (tools/oauth_conformance/driver.mjs) stays in the repository and is told that directory,
# and the whole directory is removed on exit. The version is pinned (SDK_VERSION overrides it).
# Needs node and npm; exit 0 only when the driver printed PASS.
set -euo pipefail

SDK_VERSION="${SDK_VERSION:-1.32.2}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ $# -ne 1 ] || [ -z "${CONFORMANCE_USER:-}" ] || [ -z "${CONFORMANCE_PASSWORD:-}" ]; then
    echo "usage: CONFORMANCE_USER=<name> CONFORMANCE_PASSWORD=<password> $0 <MCP endpoint URL>" >&2
    exit 2
fi
for tool in node npm; do
    command -v "$tool" >/dev/null || { echo "oauth_conformance: $tool is needed" >&2; exit 2; }
done

SDK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/oauth-conformance.XXXXXX")"
trap 'rm -rf "$SDK_DIR"' EXIT

echo "-- installing @modelcontextprotocol/sdk@$SDK_VERSION into $SDK_DIR"
( cd "$SDK_DIR" && npm install --ignore-scripts --no-audit --no-fund --silent --prefix "$SDK_DIR" "@modelcontextprotocol/sdk@$SDK_VERSION" )

# The driver runs from the repository's directory, with the SDK's location as an argument.
cd "$HERE/oauth_conformance"
exec node driver.mjs "$1" "$SDK_DIR"
