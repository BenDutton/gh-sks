# gh-sks

**Give people SSH access to your Linux server using the keys already on their GitHub account.**

Instead of copying public keys into `authorized_keys` by hand, you name the GitHub users who may log in, and which Linux account each one gets:

```bash
sudo gh-sks add ubuntu octocat
```

`octocat` can now SSH in as `ubuntu` with any key on their GitHub profile. When they add or rotate a key on GitHub, the server picks it up within 15 minutes. When they should no longer have access, one command removes it.

Only the GitHub users you list can log in. Everyone else is ignored.

## Install

On Linux (amd64 or arm64) with systemd and OpenSSH:

```bash
curl -fsSL https://github.com/BenDutton/gh-sks/releases/latest/download/install.sh | sudo bash
```

Then grant access and sync:

```bash
sudo gh-sks add ubuntu octocat
sudo gh-sks sync
```

## How it works

1. You list who can log in, in `/etc/gh-sks/github_authorized_users`.
2. Every 15 minutes, a systemd timer downloads each user's keys from `https://github.com/<user>.keys` into a local cache.
3. When someone connects, OpenSSH asks gh-sks for the allowed keys (via `AuthorizedKeysCommand`), and gh-sks answers from the cache.

Because logins only read the local cache, they keep working if GitHub is down (for up to 7 days by default, see below). Your existing `~/.ssh/authorized_keys` files are never touched, so keys you added by hand still work.

## Commands

```bash
sudo gh-sks add <linux_user> <github_user>      # grant access
sudo gh-sks add <linux_user> <github_user> --expires 2027-06-30T17:00:00Z
                                                # grant access until a set time
sudo gh-sks add <linux_user> <github_user> --from 10.8.0.0/16,203.0.113.7
                                                # only allow logins from these addresses
sudo gh-sks remove <linux_user> <github_user>   # revoke access immediately
gh-sks list                                     # show who has access and when keys last synced
sudo gh-sks sync                                # fetch keys now instead of waiting
sudo gh-sks status                              # health check: sync, cache, timer and sshd
gh-sks who <fingerprint>                        # which GitHub user owns this key?
sudo gh-sks logins                              # recent logins, with the GitHub user behind each
gh-sks check                                    # validate the config file
sudo gh-sks update                              # update to the latest release
sudo gh-sks uninstall                           # remove gh-sks completely
```

Run `gh-sks help` for every option.

## The config file

`gh-sks add` and `remove` edit `/etc/gh-sks/github_authorized_users` for you, but you can also edit it directly (or manage it with Ansible, Chef, etc.). It's one `<linux_user> <github_user>` pair per line:

```
ubuntu   octocat
ubuntu   defunkt
deploy   torvalds
deploy   contractor   expires=2027-06-30T17:00:00Z
deploy   ci           from=10.8.0.0/16,203.0.113.7
root     alice        max_stale=24h
```

Several GitHub users can share one Linux account. Run `gh-sks check` after editing: a line with a typo is skipped during sync, and `check` tells you which line and why. It also warns about grants to `root` or sudo users.

## Good to know

- **Temporary access** ends at the exact time given, even if GitHub is unreachable. It blocks new logins only; already-open SSH sessions stay open.
- **Revoking** takes effect at the next login, whether you use `gh-sks remove` or edit the file. New grants and new keys take effect at the next sync (run `sudo gh-sks sync` to apply them now).
- **Stale keys stop working.** If sync keeps failing, cached keys stop being accepted after 7 days, so a key removed from GitHub can't linger forever. Change this per mapping with `max_stale=` or for the server with `max_stale = <duration>` in `/etc/gh-sks/gh-sks.conf` (`off` disables it). Keep an emergency key in `~/.ssh/authorized_keys` if losing gh-sks would lock you out.
- **Shared accounts:** sshd's log only shows a key fingerprint. `gh-sks logins` and `gh-sks who` turn that into the GitHub user who logged in.
- **Health:** `sudo gh-sks status` exits non-zero when something is wrong, so it works in monitoring. `journalctl -u gh-sks` has the full sync log.

## Requirements

- Linux (amd64 or arm64) with systemd
- OpenSSH that reads `/etc/ssh/sshd_config.d/*.conf` (the default on current Ubuntu, Debian, Fedora and RHEL)
- Outbound HTTPS to `github.com`

## Upgrading

Run `sudo gh-sks update`. If sync has been failing on a server, check `journalctl -u gh-sks` first: newer versions stop serving keys that haven't synced for 7 days.

**From v1:** re-run the install command instead. Your config file is kept and old v1 key blocks in `authorized_keys` are cleaned up automatically. v2 uses subcommands (`gh-sks add`) instead of flags (`gh-sks --add`).

---

[Website](https://bendutton.github.io/gh-sks/) · [Releases](https://github.com/BenDutton/gh-sks/releases) · [Issues](https://github.com/BenDutton/gh-sks/issues)

*Not affiliated with or endorsed by GitHub.*
