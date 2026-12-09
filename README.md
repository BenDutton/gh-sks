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
- OpenSSH queries `gh-sks keys <linux_user>` at login via `AuthorizedKeysCommand`. Because it only reads the local cache, logins keep working even if GitHub is unreachable, until the cached keys pass their [maximum age](#maximum-cache-age) (7 days by default).
- Your users' `~/.ssh/authorized_keys` files are never touched, so manually added keys keep working as normal.

## Usage

```bash
sudo gh-sks add <linux_user> <github_user>      # grant access
sudo gh-sks add <linux_user> <github_user> --expires 2025-06-30T17:00:00Z
                                                # grant temporary access
sudo gh-sks add <linux_user> <github_user> --from 10.8.0.0/16,203.0.113.7
                                                # allow logins only from these addresses
sudo gh-sks add <linux_user> <github_user> --max-stale 24h
                                                # stop serving keys not synced for 24h
sudo gh-sks remove <linux_user> <github_user>   # revoke access immediately (works offline)
gh-sks list                                     # list mappings, last sync and cutoff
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

To check health at a glance, run `sudo gh-sks status`. It reports when each mapping's keys were last fetched successfully and its effective `max_stale`, mappings with missing keys or failed or stale syncs, cached keys past their `max_stale` cutoff (or past half of it, with the cutoff time), whether `gh-sks.timer` is enabled and running, and whether `sshd` is effectively using gh-sks. It only reads local state, so it works while GitHub is unreachable. It exits with status 1 when it finds a problem, so you can use it in monitoring. Without `sudo`, the effective `sshd` check is skipped and listed as not checked.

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
deploy ci from=10.8.0.0/16,203.0.113.7
root alice max_stale=24h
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
- **Applying changes:** `gh-sks remove` takes effect immediately, even when GitHub is unreachable: it deletes the pair's cached keys as well as its config line. Logins also check the mapping file, so a grant that it no longer lists, or lists only as expired, stops working at the next login, whether you used `remove`, `add --expires` or edited the file by hand. A longer or removed expiration needs the next successful sync (within 15 minutes by default) to reach the cache; until then the cached expiration still applies. Run `sudo gh-sks sync` to apply it right away.
- **Manual keys:** keys in `~/.ssh/authorized_keys` are not managed by gh-sks and keep working after a grant expires. Remove them yourself if needed.
- **Open sessions:** expiry blocks new logins only. SSH sessions that are already open stay open. End them yourself if needed, e.g. `sudo loginctl terminate-user <linux_user>` or `sudo pkill -u <linux_user> sshd`.

Mappings without an expiration work exactly as before.

### Source address restrictions

Add `--from <addresses>` to `gh-sks add` (or `from=<addresses>` to a line in the file) to accept a mapping's keys only from certain client addresses, such as a VPN range or a bastion host:

```bash
sudo gh-sks add deploy contractor --from 10.8.0.0/16,203.0.113.7
```

- **Format:** a comma-separated list, without spaces, of IPv4/IPv6 addresses and CIDR ranges, e.g. `10.8.0.0/16,203.0.113.7,2001:db8::/32`. Hostnames, wildcards (`*`, `?`), negation (`!`), IPv6 zones (`%eth0`) and IPv4-mapped IPv6 addresses are rejected, so the check never depends on DNS. A range must not have host bits set: write `10.8.0.0/16`, not `10.8.0.1/16` (sshd rejects such a key line outright). The list is stored normalized: sorted, without duplicates, and with `/32` and `/128` written as plain addresses. Up to 256 entries are allowed; use wider ranges for more.
- **How it applies:** `gh-sks keys` prints each key from the mapping with OpenSSH's `from="..."` option in front, so sshd rejects the key from any other address. Other mappings for the same Linux user are unaffected.
- **With expirations:** `expires=` and `from=` can be combined on one line, in either order, e.g. `deploy contractor expires=2025-06-30T17:00:00Z from=10.8.0.0/16`.
- **Changing it:** run `gh-sks add` again for the same pair to replace the restriction, or without `--from` to remove it. Like `--expires` and `--max-stale`, re-adding sets all of a pair's options at once, so pass every one you want to keep. `gh-sks list` shows each mapping's restriction (`any` when unrestricted).
- **Applying changes:** the restriction is stored with the cached keys, so a change takes effect at the next successful sync, or right away with `sudo gh-sks sync`. If GitHub is unreachable during a sync, the cached keys are kept and updated with the new restriction.
- **The same key in several mappings:** sshd accepts a key if *any* of its lines permits the connection, so an unrestricted (or differently restricted) copy of a key would silently widen a restricted one. If one Linux user would receive the same public key from mappings with different restrictions (no restriction counts as one), gh-sks serves **none** of that key's lines and logs a warning naming the key's fingerprint, the GitHub users and the restrictions. `gh-sks status` reports the affected mappings as `withheld keys`. The withheld lines stay in the cache as `#gh-sks-withheld` comments, which sshd ignores, so the key stays withheld even if a later sync can't reach GitHub for one of its owners. If a conflicting grant expires, passes its `max_stale`, or is revoked with `gh-sks remove`, `gh-sks keys` serves the remaining grant's lines again at the next login, without waiting for a sync. If the cache file has been damaged, withheld keys stay withheld until a sync that reaches GitHub rewrites it. If a sync finds a Linux user's cache damaged while GitHub is unreachable for one of its mappings, it clears that user's cached keys and reports an error, because it can't safely rebuild them; that user's GitHub logins resume at the next sync that reaches GitHub. This covers the same pair listed twice with different `from=` values and two GitHub accounts that share a key. Make the `from=` values agree, or remove one mapping, to restore access. A key that only appears under mappings with identical restrictions is served normally, and an expired mapping does not count.
- **Manual keys:** the restriction only covers keys gh-sks serves. A copy of the same key in `~/.ssh/authorized_keys` without `from=` still lets it log in from anywhere, so remove or restrict such copies yourself.
- **Invalid values:** `gh-sks add` refuses them, and `gh-sks check` reports them. A line with an invalid `from=` in the file is skipped during sync with a warning that says why, so that mapping grants no access.

**Downgrading:** older gh-sks versions do not check expirations at login and serve the cache as-is. They skip `expires=` lines in the config as malformed, so their first successful sync removes temporary grants. Until then, cached temporary keys keep working past their expiration. Before installing an older version, remove the `expires=` lines (or the temporary mappings) and run `sudo gh-sks sync`, or clear the cache with `sudo rm -f /var/lib/gh-sks/keys/*`.

Older versions also skip `from=` lines as malformed, so their first successful sync removes source-restricted mappings and their keys. Until then they serve the cached keys as-is; because the restriction is stored as the `from="..."` key option, sshd keeps enforcing it. If you want to keep these users' access on an older version, remove the `from=` field (accepting unrestricted logins) before downgrading and run `sudo gh-sks sync`.

Older versions also don't withhold keys with conflicting restrictions. If a restricted mapping shares a key with an unrestricted mapping for the same Linux user, an older version skips the restricted mapping but still serves the key, without `from=`, through the unrestricted one. Before downgrading, remove the unrestricted mappings that share keys with restricted ones (the sync warnings name them) and run `sudo gh-sks sync`.

Versions without `max_stale` support likewise skip `max_stale=` lines as malformed, so those mappings lose access at their first successful sync; remove the `max_stale=` fields before downgrading. They ignore `/etc/gh-sks/gh-sks.conf` and serve cached keys regardless of age. They still read cached lines that carry `synced=` (they treat it as part of the key's comment), so logins and expirations keep working. They skip fingerprint-history lines whose start is uncertain (written as `<time>~<time>`), so `logins` may show those periods as `unknown`.

### Maximum cache age

If sync keeps failing (GitHub unreachable, DNS or proxy broken, timer disabled), gh-sks would otherwise serve the last keys it cached indefinitely, including a key a user has since removed from GitHub. To prevent that, each GitHub user's cached keys stop being served once they haven't been refreshed by a successful sync within `max_stale`.

- **Default:** `7d`. It applies to every mapping unless you set something else.
- **Global setting:** put `max_stale = <duration>` in `/etc/gh-sks/gh-sks.conf` (create it if needed; `#` comments allowed). The `gh-sks` service user must be able to read it, like the mapping file (for example `root:gh-sks` mode `0640`); `gh-sks install` fixes the permissions of an existing file, and a file the service cannot read falls back to the 7-day default with a warning in the sync log (`sudo gh-sks status` also reports a mapping or settings file the service account cannot read):
  ```
  max_stale = 72h
  ```
- **Per mapping:** add `max_stale=<duration>` to a line in `/etc/gh-sks/github_authorized_users`, or pass `--max-stale <duration>` to `gh-sks add`. It overrides the global setting:
  ```
  root alice max_stale=24h
  deploy ci-bot max_stale=off
  ```
- **Changing it:** `gh-sks add` sets a pair's options together, so re-running it without `--max-stale` returns the pair to the global value (and without `--expires` makes it permanent, and without `--from` lifts its source restriction).
- **Values:** a whole number of days followed by hours, minutes or seconds, e.g. `7d`, `1d12h`, `36h` or `90m`; or `off` to disable the check at that level. `gh-sks add` rejects invalid values. During sync, a mapping line with an invalid value is skipped with a warning (like any malformed line), and an invalid global value is ignored with a warning in favor of the 7d default. The minimum is `1m`. Keep the limit well above the sync interval (15 minutes); `add` warns about values under an hour.
- **When it applies:** `gh-sks keys` checks each key's last sync time against the server clock on every login, and reads the settings directly, so the cutoff doesn't depend on sync running and a changed limit takes effect at the next login. Keys for a pair that the mapping file no longer grants are not served at all, so removing a mapping can't bring its keys back under a looser global limit. If the mapping file can't be read at login, keys are judged by the global limit alone; if the settings file can't be read, by the 7d default.
- **Per GitHub user:** sync records when it last fetched each GitHub user's keys (a `synced=` field on each cached line). A sync that fetches some users and fails on others only refreshes the ones it fetched.
- **Visibility:** sync logs an error for every failed fetch, a warning once a mapping's cached keys pass half their `max_stale` (with the cutoff time), and an error once the cutoff passes. It keeps those keys in the cache with their sync time, and logins refuse them; raising the limit or the next successful sync puts them back in use, and editing `max_stale` by hand can never race a sync into deleting them. `gh-sks list` shows each mapping's effective `max_stale`, last successful sync, and when its keys stop being served. A mapping whose keys are past the cutoff shows as `(stale, not served)`. For a mapping with no cached keys (none on GitHub, or removed), `list` takes its last successful fetch from `/var/lib/gh-sks/status.json` and marks it `(no keys cached)`; `sudo gh-sks status` adds the same cutoffs to its health report.
- **Fallback:** keys in `~/.ssh/authorized_keys` are not managed by gh-sks and keep working, so keep an emergency key there on servers where losing gh-sks access would lock you out.

**Upgrading:** this check is on by default, so a server whose sync has been broken for 7 days will stop accepting gh-sks keys after upgrading. Check `journalctl -u gh-sks` before upgrading, or set `max_stale = off` in `/etc/gh-sks/gh-sks.conf` to keep the old behavior. Keys cached by an older version have no sync time: they keep working until the first sync after the upgrade, which either refreshes them or, if GitHub can't be reached, starts their clock at that moment.

### Who logged in?

When several GitHub users share one Linux account, sshd's log shows only the key fingerprint:

```
Accepted publickey for deploy from 203.0.113.7 port 51234 ssh2: ED25519 SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU
```

`gh-sks who` maps a fingerprint (with or without the `SHA256:` prefix) to the Linux and GitHub users it belongs to. It reads only the local cache, so it works offline, and it exits with status 1 when no key matches. A cached key is shown as `active` only if a login would accept it; one whose mapping is gone or that is past its `max_stale` shows as `not served`:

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
- Each login is matched against who held the key at that time, so a key that moved from one GitHub account to another is attributed to the account that had it. A key that was removed and added back is attributed only for the periods it was cached. Logins made with a key that has since been revoked are still attributed and marked `(removed)`. They are also marked `(uncertain)` when the login came after the last sync that saw the key, since the key may already have been removed by then. A key kept in the cache past its `max_stale` counts as held only until logins stopped accepting it (its cutoff or expiration under any of its mapping lines, or, if its mapping was removed, the last sync that saw it), and its logins are marked `(not served)`. A key that is served again after `max_stale` is raised by hand is marked `(uncertain)` for logins between its previous period and the next sync, which records when it resumed; `gh-sks add` records the change at once.

## Requirements

- Linux (`amd64` or `arm64`) with `systemd`
- OpenSSH with `Include /etc/ssh/sshd_config.d/*.conf` enabled (default on modern Ubuntu, Debian, Fedora, and RHEL)
- Outbound HTTPS access to `github.com`

## Upgrading from v1

Re-run the install command above. Your existing `/etc/gh-sks/github_authorized_users` file is kept, and legacy `# --- BEGIN gh-sks managed keys ---` blocks are removed from `authorized_keys` automatically once the initial sync and `sshd` reload succeed.

Note that v2 uses subcommands (`gh-sks add`) instead of flags (`gh-sks --add`), and `gh-sks --update` from v1 cannot upgrade to v2.

---

*Not affiliated with or endorsed by GitHub.*
