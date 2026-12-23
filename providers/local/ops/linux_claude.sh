#!/bin/bash
# Keeps a Claude Code session with Remote Control running on a Linux server (LINUX_CLAUDE.md).
# linux_claude.service runs it inside tmux. It starts Claude again 30 s after it exits.
# CLAUDE_SESSION picks the conversation to resume; without it, the latest one in ~/Dev goes on.
name=$(hostname -s)
export PATH="$HOME/.local/bin:$PATH"
cd "$HOME/Dev" || exit 1
pick=(--continue)
if [ -n "${CLAUDE_SESSION:-}" ]; then
    pick=(--resume "$CLAUDE_SESSION")
fi
# Wait up to 5 minutes for the network, so Remote Control can connect at boot.
for _ in {1..60}; do
    curl -s -o /dev/null --max-time 5 https://api.anthropic.com && break
    sleep 5
done
while :; do
    claude "${pick[@]}" --remote-control "$name" --permission-mode auto
    echo "claude exited ($?); starting again in 30 s"
    sleep 30
done
