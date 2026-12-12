#!/bin/bash
# mac_wifi.command - builds mac_wifi.swift when it is newer than the binary and runs it in this window. A .command
# file opens in Terminal from Finder or `open`.
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)/mac_wifi.swift
BIN=$HOME/Library/Caches/cbase-mac-wifi/mac_wifi
mkdir -p "$(dirname "$BIN")"
[ "$BIN" -nt "$SRC" ] || swiftc -O -o "$BIN" "$SRC"
exec "$BIN"
