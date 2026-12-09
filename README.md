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
sudo gh-sks add <linux_user> <github_user> --expires 2025-06-30T17:00:00Z
                                                # grant temporary access
sudo gh-sks remove <linux_user> <github_user>   # revoke access immediately (works offline)
gh-sks list                                     # list current mappings
gh-sks check [<file>|-]                         # validate a mapping file
sudo gh-sks sync                                # sync keys now (runs every 15m automatically)
sudo gh-sks sync --dry-run                      # preview changes without writing
gh-sks keys <linux_user>                        # show cached keys for a user
sudo gh-sks status                              # show sync, cached key, timer and sshd health
gh-sks who <fingerprint>                        # show who owns a key fingerprint
sudo gh-sks logins [--since <time>]             # show recent logins and their GitHub users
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
deploy contractor expires=2025-06-30T17:00:00Z
```

### Checking the mapping file

Sync skips a malformed line with only a journal warning, so a typo silently drops that grant. `gh-sks check` validates a file before it goes live, using the same parser as sync:

```bash
gh-sks check                                    # check /etc/gh-sks/github_authorized_users
gh-sks check path/to/github_authorized_users    # check another file
gh-sks check - < github_authorized_users        # read from stdin
```

It needs no root and doesn't touch the cache, the sshd config or GitHub. Each problem is printed as `<file>:<line>: <error|warning>: <message>`.

- **Errors** are lines sync would skip: the wrong number of fields, an invalid Linux or GitHub username, an unknown or repeated `key=value` field, or a value that doesn't parse, such as a bad `expires=` timestamp.
- **Warnings** are valid lines that are probably a mistake: a `<linux_user> <github_user>` pair listed more than once, a grant that has already expired, a Linux user that doesn't exist on this machine, and mappings to privileged accounts (`root`, user ID 0, or members of `sudo` or `wheel`).

Accounts and group memberships are looked up with `getent` and `id`, so users from LDAP, SSSD and other account services count. If a lookup fails for any reason other than the account not existing, or `getent` or `id` isn't installed so only the local files could be read, `check` warns that it couldn't finish that check rather than passing it silently.

| Exit status | Meaning |
| --- | --- |
| 0 | No errors (warnings allowed) |
| 1 | At least one error, or any warning with `--strict` |
| 2 | The file couldn't be read, or the arguments were wrong |

Options: `--strict` fails on warnings too, `--quiet` (`-q`) prints nothing and only sets the exit status, and `--no-local` skips the checks against this machine's accounts, for a file prepared on another host or in CI.

In CI, or anywhere the file is prepared away from the server:

```bash
gh-sks check --no-local --strict config/github_authorized_users
```

With Ansible, `validate` checks the new file before it replaces the old one:

```yaml
- name: Install gh-sks mappings
  ansible.builtin.template:
    src: github_authorized_users.j2
    dest: /etc/gh-sks/github_authorized_users
    mode: "0644"
    validate: gh-sks check --quiet %s
```

### Temporary access

Add `--expires <time>` to `gh-sks add` (or `expires=<time>` to a line in the file) to grant access that ends on its own:

- **Format:** an [RFC 3339](https://www.rfc-editor.org/rfc/rfc3339) timestamp with a UTC offset and whole seconds, e.g. `2025-06-30T17:00:00Z` or `2025-06-30T19:00:00+02:00`. It is stored in UTC. Date-only values and times without an offset are rejected so the cutoff never depends on the server's time zone.
- **When it applies:** the grant stops authorizing logins at the exact timestamp. `gh-sks keys` checks it against the server clock on every login attempt, so expiry doesn't wait for the next sync and works when GitHub is unreachable. The next sync also removes the expired keys from the cache.
- **Scope:** only that `<linux_user> <github_user>` pair loses access. Other mappings for the same Linux user or the same GitHub user are unaffected.
- **Changing it:** run `gh-sks add` again for the same pair to change the expiration, or without `--expires` to make it permanent. `gh-sks remove` deletes the pair whatever its expiration. `gh-sks list` shows each mapping's expiration.
- **Applying changes:** `gh-sks remove` takes effect immediately, even when GitHub is unreachable: it deletes the pair's cached keys as well as its config line. `add` only edits the config file, and logins only read the cache, so a new or changed expiration takes effect at the next successful sync, within 15 minutes by default. Until then the cached expiration still applies. Run `sudo gh-sks sync` to apply it right away.
- **Manual keys:** keys in `~/.ssh/authorized_keys` are not managed by gh-sks and keep working after a grant expires. Remove them yourself if needed.
- **Open sessions:** expiry blocks new logins only. SSH sessions that are already open stay open. End them yourself if needed, e.g. `sudo loginctl terminate-user <linux_user>` or `sudo pkill -u <linux_user> sshd`.

Mappings without an expiration work exactly as before.

**Downgrading:** older gh-sks versions do not check expirations at login and serve the cache as-is. They skip `expires=` lines in the config as malformed, so their first successful sync removes temporary grants. Until then, cached temporary keys keep working past their expiration. Before installing an older version, remove the `expires=` lines (or the temporary mappings) and run `sudo gh-sks sync`, or clear the cache with `sudo rm -f /var/lib/gh-sks/keys/*`.

### Who logged in?

When several GitHub users share one Linux account, sshd's log shows only the key fingerprint:

```
Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
```

`gh-sks who` maps a fingerprint (with or without the `SHA256:` prefix) to the Linux and GitHub users it belongs to. It reads only the local cache, so it works offline, and it exits with status 1 when no key matches:

```bash
gh-sks who SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
```

`gh-sks logins` reads sshd's `Accepted publickey` messages from the systemd journal (the last 24 hours by default) and attributes each one:

```bash
sudo gh-sks logins --since "2026-12-01"
```

```
TIME                  LINUX USER  GITHUB USER  FROM
2026-12-08T14:02:11Z  deploy      contractor   203.0.113.7
2026-12-08T15:40:02Z  deploy      unknown      198.51.100.4
```

- `--since` takes anything `journalctl --since` accepts, such as `today`, `-2h`, or `2026-12-01 09:00`.
- Entries are matched by sshd's syslog identifier (`sshd`, or `sshd-session` on OpenSSH 9.8+), so it works whether the service is named `ssh` or `sshd`. It needs no change to the sshd config.
- Reading other services' journal entries needs root or membership in the `adm` or `systemd-journal` group. If sshd logs only to syslog (`/var/log/auth.log`, `/var/log/secure`), copy the fingerprint from there into `gh-sks who`.
- Keys not managed by gh-sks, such as those in `~/.ssh/authorized_keys`, show as `unknown`.
- Each sync records the fingerprints it cached, and each period during which a key was cached, in `/var/lib/gh-sks/fingerprints`. Entries are kept for 180 days after they were last seen.
- Each login is matched against who held the key at that time, so a key that moved from one GitHub account to another is attributed to the account that had it. A key that was removed and added back is attributed only for the periods it was cached. Logins made with a key that has since been revoked are still attributed and marked `(removed)`. They are also marked `(uncertain)` when the login came after the last sync that saw the key, since the key may already have been removed by then.

## Requirements

- Linux (`amd64` or `arm64`) with `systemd`
- OpenSSH with `Include /etc/ssh/sshd_config.d/*.conf` enabled (default on modern Ubuntu, Debian, Fedora, and RHEL)
- Outbound HTTPS access to `github.com`

## Upgrading from v1

Re-run the install command above. Your existing `/etc/gh-sks/github_authorized_users` file is kept, and legacy `# --- BEGIN gh-sks managed keys ---` blocks are removed from `authorized_keys` automatically once the initial sync and `sshd` reload succeed.

Note that v2 uses subcommands (`gh-sks add`) instead of flags (`gh-sks --add`), and `gh-sks --update` from v1 cannot upgrade to v2.

---

*Not affiliated with or endorsed by GitHub.*
