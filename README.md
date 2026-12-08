# gh-sks (GitHub SSH Key Sync)

Grant specific GitHub users SSH access to your Linux server using the public keys on their GitHub account. Only the GitHub users you explicitly map to a Linux account are allowed - grant or revoke access by adding or removing one line of config.

## How It Works

1. You map Linux users to GitHub users in `/etc/gh-sks/github_authorized_users`.
2. A **systemd timer** runs `gh-sks sync` every 15 minutes. It fetches `https://github.com/<user>.keys` for each mapped GitHub user and caches the keys in `/var/lib/gh-sks/keys/`.
3. When someone connects, **sshd** asks `gh-sks keys <linux_user>` for the allowed keys (via `AuthorizedKeysCommand`). This only reads the local cache, so logins keep working if GitHub is unreachable.

Your users' `~/.ssh/authorized_keys` files are never modified, so keys you add there manually keep working as normal.

## Install

Run as **root** (or with `sudo`):

```bash
curl -fsSL https://github.com/BenDutton/gh-sks/releases/latest/download/install.sh | sudo bash
```

This downloads and verifies the `gh-sks` binary, then runs `gh-sks install`, which:

1. Installs the binary to `/usr/local/bin/gh-sks`.
2. Creates an unprivileged `gh-sks` system user that fetches and serves keys.
3. Creates `/etc/gh-sks/github_authorized_users` if it doesn't already exist.
4. Installs and starts the `gh-sks.timer` systemd timer.
5. Adds `/etc/ssh/sshd_config.d/10-gh-sks.conf`, checks it with `sshd -t` and reloads sshd.

Then add a mapping:

```bash
sudo gh-sks add azureuser octocat
sudo gh-sks sync
```

## Managing Mappings

```bash
sudo gh-sks add <linux_user> <github_user>      # grant access
sudo gh-sks remove <linux_user> <github_user>   # revoke access
gh-sks list                                     # show mappings
```

Changes apply on the next sync (within 15 minutes). Run `sudo gh-sks sync` to apply them immediately.

You can also edit the config file directly. Use one `<linux_user> <github_user>` mapping per line. Blank lines and lines starting with `#` are ignored.

```
# Grant azureuser access via two GitHub accounts
azureuser octocat
azureuser defunkt

# Separate deploy user
deploy torvalds
```

## Checking Status

```bash
systemctl status gh-sks.timer      # when the next sync runs
journalctl -u gh-sks               # sync logs
sudo gh-sks sync --dry-run         # show the keys that would be cached
gh-sks keys azureuser              # show the keys sshd will accept
```

## Requirements

- Linux on amd64 or arm64
- **systemd**
- **OpenSSH** with `Include /etc/ssh/sshd_config.d/*.conf` in `sshd_config` (the default on current Ubuntu, Debian, Fedora and RHEL)
- Network access to `github.com`

## CLI Reference

| Command | Description |
|---------|-------------|
| `sudo gh-sks add <linux_user> <github_user>` | Add a mapping |
| `sudo gh-sks remove <linux_user> <github_user>` | Remove a mapping |
| `gh-sks list` | List mappings |
| `sudo gh-sks sync [--dry-run]` | Refresh cached keys from GitHub now |
| `gh-sks keys <linux_user>` | Print cached keys for a user (used by sshd) |
| `sudo gh-sks install` | Install or repair the system integration |
| `sudo gh-sks update` | Update to the latest release |
| `sudo gh-sks uninstall` | Remove gh-sks, its timer, sshd config, cache and config |
| `gh-sks version` | Print the installed version |

## Upgrading from v1 (Bash version)

Re-run the install one-liner. Your existing config file is kept. Once the first sync succeeds, the installer removes the old `# --- BEGIN gh-sks managed keys ---` blocks from `authorized_keys` files, since keys are now served through sshd instead.

Breaking changes:

- Commands are now subcommands (`gh-sks add`, not `gh-sks --add`). Running `gh-sks` with no arguments shows help instead of syncing.
- Keys are no longer written to `~/.ssh/authorized_keys`.
- The timer runs every 15 minutes instead of hourly.
- Linux usernames in the config are case-sensitive, and lines with more than two fields are ignored with a warning.
- `gh-sks --update` from v1 can't install v2. Use the install one-liner instead.

## Development

```bash
go test ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/gh-sks
```

---

*`gh-sks` is an independent open-source project and is not affiliated with, endorsed by, or an official product of GitHub, Inc.*
