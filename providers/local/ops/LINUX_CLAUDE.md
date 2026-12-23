# Claude Code on a Linux server

## Quick start

1. Install `tmux` and Claude Code.
2. Run `cd ~/Dev && claude`.
3. Log in, accept the trust question, send one message, and type `/exit`.
4. In the `cbase` folder, run these commands:

        install -D -m 755 providers/local/ops/linux_claude.sh ~/.local/bin/linux_claude.sh
        install -D -m 644 providers/local/ops/linux_claude.service ~/.config/systemd/user/claude.service
        sudo loginctl enable-linger "$USER"
        systemctl --user daemon-reload
        systemctl --user enable --now claude

## What it does

The service keeps one Claude Code session in `tmux`, with Remote Control.
It is the Linux version of `mac_claude.plist` ([MAC_RUNBOOK.md](MAC_RUNBOOK.md)).
It starts at boot, before you log in.
At start, it waits up to 5 minutes for the network.
It starts Claude again 30 seconds after Claude stops.
The session uses auto permission mode.
The method was tested on Ubuntu Server 26.04.

## Daily use

| Task | Command |
|------|---------|
| See the session | `tmux -L claude attach` |
| Leave the session | Press `Ctrl-b`, then `d`. |
| Check the service | `systemctl --user status claude` |
| Restart the service | `systemctl --user restart claude` |
| Stop it permanently | `systemctl --user disable --now claude` |

Use `tmux -L claude attach` to open the conversation.
A second `claude --continue` in `~/Dev` opens the same conversation twice.

## Select a conversation

The service continues the latest conversation in `~/Dev`.
To keep one conversation, write its ID into `~/.config/cbase/claude.env`:

    CLAUDE_SESSION=<session id>

## A laptop as the server

Run these commands to keep the laptop awake with the lid closed:

    sudo systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target
    sudo mkdir -p /etc/systemd/logind.conf.d
    printf '[Login]\nHandleLidSwitch=ignore\n' | sudo tee /etc/systemd/logind.conf.d/lid.conf

Then restart the laptop to apply the lid setting.
