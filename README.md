<div align="center">

# 🔑 gh-sks

**Give people SSH access to your Linux server using the keys already on their GitHub account.**

No more copying public keys into `authorized_keys`. Grant, expire and revoke access with one command.

[![Latest release](https://img.shields.io/github/v/release/BenDutton/gh-sks?color=3fb950&label=release)](https://github.com/BenDutton/gh-sks/releases/latest)
[![CI](https://github.com/BenDutton/gh-sks/actions/workflows/ci.yml/badge.svg)](https://github.com/BenDutton/gh-sks/actions/workflows/ci.yml)
![Platform](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-blue)
[![GitHub stars](https://img.shields.io/github/stars/BenDutton/gh-sks?style=flat&color=yellow)](https://github.com/BenDutton/gh-sks/stargazers)

[Install](#-install) · [Commands](#-commands) · [Website](https://bendutton.github.io/gh-sks/)

<img src=".github/assets/demo.svg" alt="Terminal demo: gh-sks add grants octocat SSH access, sync fetches their GitHub keys, logins shows who logged in, and remove revokes access" width="860">

</div>

## ✨ Why gh-sks?

Name the GitHub users who may log in, and which Linux account each one gets. gh-sks keeps their keys up to date for you.

|     |     |
| --- | --- |
| 🔄 **Always current**<br>Someone adds or rotates a key on GitHub, and the server picks it up within 15 minutes. | 🔒 **Allow-list only**<br>Only the GitHub users you list can log in. Everyone else is ignored. |
| ⏳ **Temporary access**<br>`--expires` ends access at an exact time, even if GitHub is unreachable. | 🌐 **Source restrictions**<br>`--from` limits a grant to a VPN range or bastion host. |
| 🛟 **Survives GitHub outages**<br>Logins read a local cache, so they keep working when GitHub is down. | 🕵️ **Know who logged in**<br>On shared accounts, `gh-sks logins` names the GitHub user behind each login. |
| 🧹 **Leaves your files alone**<br>`~/.ssh/authorized_keys` is never touched, so hand-added keys keep working. | 🩺 **Monitoring-ready**<br>`gh-sks status` exits non-zero when sync, the cache, the timer or sshd has a problem. |

## 🚀 Install

On Linux (amd64 or arm64) with systemd and OpenSSH:

```bash
curl -fsSL https://github.com/BenDutton/gh-sks/releases/latest/download/install.sh | sudo bash
```

Then grant access and sync:

```bash
sudo gh-sks add ubuntu octocat   # octocat may log in as ubuntu
sudo gh-sks sync                 # fetch their keys now instead of waiting
```

That's it: `octocat` can now `ssh ubuntu@your-server` with any key on their GitHub profile.

> [!TIP]
> Keep an emergency key in `~/.ssh/authorized_keys`. gh-sks never touches that file, so it still works if gh-sks can't serve keys.

## 📖 Commands

### Manage access

| Command | Description |
| --- | --- |
| `sudo gh-sks add <linux_user> <github_user>` | Let a GitHub user log in as a Linux account |
| `sudo gh-sks remove <linux_user> <github_user>` | Revoke access immediately |
| `gh-sks list` | Show who has access and when their keys last synced |

`add` takes these options:

| Option | Example | Effect |
| --- | --- | --- |
| `--expires <time>` | `2027-06-30T17:00:00Z` | Access ends at this time, even if GitHub is unreachable |
| `--from <addresses>` | `10.8.0.0/16,203.0.113.7` | Only allow logins from these IPs or CIDR ranges |
| `--max-stale <duration>` | `24h` or `off` | Stop accepting keys that haven't synced for this long (default `7d`) |

```bash
sudo gh-sks add deploy contractor --expires 2027-06-30T17:00:00Z --from 10.8.0.0/16
```

### See what's happening

| Command | Description |
| --- | --- |
| `sudo gh-sks logins [--since <time>]` | Recent SSH logins, with the GitHub user behind each |
| `gh-sks who <fingerprint>` | Which GitHub user owns this key? |
| `sudo gh-sks status` | Health check of sync, cache, timer and sshd (exits non-zero on problems) |

### Maintenance

| Command | Description |
| --- | --- |
| `sudo gh-sks sync [--dry-run]` | Fetch keys now instead of waiting for the 15-minute timer |
| `gh-sks check [<file>]` | Validate the config file |
| `sudo gh-sks update` | Update to the latest release (from v1, re-run the install command) |
| `sudo gh-sks uninstall` | Remove gh-sks completely |

Run `gh-sks help` for every option.

Output is coloured when it goes to a terminal. Set `NO_COLOR=1` to turn colour off, or `FORCE_COLOR=1` to keep it when piping.

> [!NOTE]
> `add` and `remove` edit `/etc/gh-sks/github_authorized_users`, one `<linux_user> <github_user> [options]` per line. You can also manage that file with Ansible, Chef and similar tools; run `gh-sks check` after editing it.

---

<div align="center">

**If gh-sks saves you from pasting another public key, consider giving it a ⭐**

[Website](https://bendutton.github.io/gh-sks/) · [Releases](https://github.com/BenDutton/gh-sks/releases) · [Issues](https://github.com/BenDutton/gh-sks/issues)

<sub>This is not an official GitHub product. Provided "as is", without warranty of any kind. Use at your own risk.</sub>

</div>
