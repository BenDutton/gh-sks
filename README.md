# gh-sks

Let specific GitHub users log in to your Linux server over SSH using the public keys on their GitHub account.

Only the GitHub users you explicitly map to a Linux account are allowed. Grant or revoke access with a single command.

## Quick Start

Install on Linux (amd64 or arm64):

```bash
curl -fsSL https://github.com/BenDutton/gh-sks/releases/latest/download/install.sh | sudo bash
```

Grant a GitHub user access to a Linux account and sync right away:

```bash
sudo gh-sks add ubuntu octocat
sudo gh-sks sync
```

## How It Works

- You map Linux accounts to GitHub usernames in `/etc/gh-sks/github_authorized_users`.
- A `systemd` timer syncs `https://github.com/<user>.keys` every 15 minutes into a local cache (`/var/lib/gh-sks/keys/`), running as an unprivileged `gh-sks` user.
- OpenSSH queries `gh-sks keys <linux_user>` at login via `AuthorizedKeysCommand`. Because it only reads the local cache, logins keep working even if GitHub is unreachable.
- Your users' `~/.ssh/authorized_keys` files are never touched, so manually added keys keep working as normal.

## Usage

```bash
sudo gh-sks add <linux_user> <github_user>      # grant access
sudo gh-sks remove <linux_user> <github_user>   # revoke access
gh-sks list                                     # list current mappings
sudo gh-sks sync                                # sync keys now (runs every 15m automatically)
sudo gh-sks sync --dry-run                      # preview changes without writing
gh-sks keys <linux_user>                        # show cached keys for a user
sudo gh-sks status                              # show sync, cached key, timer and sshd health
sudo gh-sks update                              # update to the latest release
sudo gh-sks uninstall                           # remove gh-sks, timer, sshd config, and cache
```

To check health at a glance, run `sudo gh-sks status`. It reports when each mapping's keys were last fetched successfully, mappings with missing keys or failed or stale syncs, whether `gh-sks.timer` is enabled and running, and whether `sshd` is effectively using gh-sks. It only reads local state, so it works while GitHub is unreachable. It exits with status 1 when it finds a problem, so you can use it in monitoring. Without `sudo`, the effective `sshd` check is skipped and listed as not checked.

For full sync logs:

```bash
journalctl -u gh-sks
```

You can also edit `/etc/gh-sks/github_authorized_users` directly, using one `<linux_user> <github_user>` pair per line (`#` comments and blank lines are ignored):

```
ubuntu octocat
ubuntu defunkt
deploy torvalds
```

## Requirements

- Linux (`amd64` or `arm64`) with `systemd`
- OpenSSH with `Include /etc/ssh/sshd_config.d/*.conf` enabled (default on modern Ubuntu, Debian, Fedora, and RHEL)
- Outbound HTTPS access to `github.com`

## Upgrading from v1

Re-run the install command above. Your existing `/etc/gh-sks/github_authorized_users` file is kept, and legacy `# --- BEGIN gh-sks managed keys ---` blocks are removed from `authorized_keys` automatically once the initial sync and `sshd` reload succeed.

Note that v2 uses subcommands (`gh-sks add`) instead of flags (`gh-sks --add`), and `gh-sks --update` from v1 cannot upgrade to v2.

---

*Not affiliated with or endorsed by GitHub.*
