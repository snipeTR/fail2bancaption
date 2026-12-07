# fail2bancaption

🇹🇷 **Türkçe için:** [README.tr.md](README.tr.md)

> [!WARNING]
> **This script has NOT been run on a real system yet.**
>
> The current version (v1.2.0) was written and code-reviewed only. Package
> installation, service restarts, the SSH IPv6 change and every rollback path
> are **untested**. (An earlier version, v1.0, was dry-run on one Ubuntu 24.04
> server and the fail2ban config it generated passed `fail2ban-client -t`.)
>
> **Before using it:**
> 1. **Always run it with `--dry-run` first** and read what it would do.
> 2. Try it on a disposable VM, or on a server you can reach through your
>    provider's web console (VNC/KVM) in case SSH breaks.
> 3. Keep your current SSH session open while it runs, and open a **second**
>    session to confirm you can still log in before closing the first one.
>
> Use at your own risk.

---

An interactive installer that sets up **fail2ban** to protect **SSH** against
brute-force attacks, with escalating bans, ISP whitelists so you don't lock
yourself out, and an optional IPv4-only SSH mode.

There are two versions of the same script. Only the UI language differs:

| File | UI language |
|---|---|
| **`ssh-guard.sh`** | English |
| `ssh-guard-kur.sh` | Turkish |

They write the same config files, so either one can uninstall what the other
installed.

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [Ban rule presets](#ban-rule-presets)
- [ISP whitelist](#isp-whitelist)
- [Optional: IPv4-only SSH](#optional-ipv4-only-ssh)
- [Wizard steps](#wizard-steps)
- [Command-line options](#command-line-options)
- [Files it creates or changes](#files-it-creates-or-changes)
- [Safety mechanisms](#safety-mechanisms)
- [Uninstall](#uninstall)
- [If you lock yourself out](#if-you-lock-yourself-out)
- [Supported platforms](#supported-platforms)
- [Known limitations](#known-limitations)
- [Editing the ISP lists](#editing-the-isp-lists)

## What it does

- Installs fail2ban if it is missing, using the system package manager
  (enables EPEL on RHEL-family systems).
- Detects the SSH port(s), the log source (systemd journal or a log file), the
  firewall backend (firewalld / nftables / iptables) and the fail2ban version.
- Writes **its own** jail file. It does not edit your existing
  `jail.conf` / `jail.local`.
- **Escalating bans:** a first offence gets a normal ban; an IP that comes back
  after being banned gets a much longer ban.
- **ISP whitelist:** the IP blocks of the ISPs you choose are never banned, so a
  few wrong password attempts from home or mobile don't lock you out.
- Can fetch the current IPv4 and IPv6 blocks of more ISPs from RIPE by AS number.
- Can optionally restrict SSH to IPv4 only, with verification and automatic
  rollback.
- Supports dry-run, backups, rollback and uninstall.

## Quick start

```bash
# 1. Download
curl -fsSLO https://raw.githubusercontent.com/snipeTR/fail2bancaption/main/ssh-guard.sh

# 2. Read it
less ssh-guard.sh

# 3. Dry run: shows detected system, summary and the exact config files. Changes nothing.
sudo bash ssh-guard.sh --dry-run

# 4. Install (interactive wizard)
sudo bash ssh-guard.sh
```

Non-interactive example:

```bash
sudo bash ssh-guard.sh -y --preset=strict --groups=ttnet,turkcell
```

## Ban rule presets

| Preset | Failed attempts | Counted within | First ban | Repeat offender | sshd filter mode |
|---|---|---|---|---|---|
| **`strict`** (**default**) | 4 | 1 hour | 1 week | ~99 months (~8.3 years) | `aggressive` |
| `soft` | 5 | 15 minutes | 1 hour | 7 days | `normal` |
| custom | your values | your values | your values | your values | your choice |

Both scripts accept the English names (`strict`, `soft`) and the Turkish
names (`sert`, `yumusak`).

- **`aggressive` mode** also counts aborted connections and invalid handshakes,
  not only wrong passwords, so bots are caught faster.
- **How the repeat ban works:** on fail2ban 0.11+ it uses
  `bantime.increment = true` with `bantime.multipliers = 1 N`, where
  `N = ceil(repeat / first ban)` (431 for the strict preset). The first ban is
  `bantime × 1`, every later ban is `bantime × N`. This mechanism was verified on
  a live server with an equivalent hand-written config.
- fail2ban only remembers past bans for `dbpurgeage` (default: 1 day). The script
  raises it to the repeat-ban length + 30 days. Without this, the repeat ban would
  never trigger.
- **fail2ban older than 0.11** has no incremental bans. In that case the script
  adds a `recidive` jail instead.

## ISP whitelist

### Built-in lists (IPv4)

| ID | Label | Blocks | IPv4 addresses |
|---|---|---|---|
| `ttnet` | Türk Telekom / TTNET (fixed line) | 9 | ~7.4 million |
| `turkcell` | Turkcell (mobile) | 6 | ~1.4 million |
| `vodafone` | Vodafone (mobile) | 6 | ~460 thousand |
| `ttmobil` | Türk Telekom (mobile) | 7 | ~1.1 million |

All four are selected by default. Overlapping blocks are merged, so all four
together come to 26 blocks and about 10 million addresses.

> [!CAUTION]
> **Data quality: check these lists before you rely on them.**
> - **Labels:** the three mobile lists were supplied without operator names.
>   The labels Turkcell, Vodafone and TT Mobil were assigned by the order of
>   the lists and are not verified.
> - **Block owners:** a partial RIPE check found that `185.85.184.0/22` belongs
>   to another company (Netavo). It also found that `31.145.0.0/16`,
>   `31.206.0.0/16`, `46.221.0.0/18` and `212.15.0.0/19` in the "TT Mobil" list
>   are Vodafone Net fixed-line blocks.
> - **Effect:** extra blocks only widen the whitelist. Missing blocks are more
>   dangerous, because you could still be banned.

### Blocks fetched from RIPE (IPv4 + IPv6)

In the wizard, or with `--asn=`, you can whitelist networks by AS number.
Their **current** announced prefixes (IPv4 and IPv6) are downloaded from
`stat.ripe.net` at install time. Only the AS number is sent to RIPE.

| Built-in choice | AS number |
|---|---|
| Turkcell Superonline (fixed line) | 34984 |
| TurkNet (fixed line) | 12735 |
| Vodafone Net (fixed line) | 15924 |

You can type any other AS number, for example `9121` for TTNET's IPv6 blocks.
**34984 and 12735 were not verified against RIPE when they were added.**

If RIPE can't be reached, the wizard tells you right away and lets you retry or
continue without those networks.

### Your own IP

The script detects the IP you are connected from. If it is not covered by the
whitelist, the wizard warns you and offers to add it. For an IPv6 connection it
offers your **/64 prefix**, because IPv6 privacy addresses change often.

## Optional: IPv4-only SSH

If you choose it, the script disables SSH over IPv6:

1. It writes `AddressFamily inet`:
   - into `/etc/ssh/sshd_config.d/00-ssh-guard-ipv4.conf` if your
     `sshd_config` includes that directory. The `00-` prefix makes sure it is
     read first, because sshd uses the first value it reads.
   - otherwise, at the **top** of `/etc/ssh/sshd_config`.
2. On systems with **systemd socket activation** (for example Ubuntu 22.10+,
   where `ssh.socket` owns port 22), it also writes a socket override, because
   sshd's own setting does not control that listener.
3. It checks the config with `sshd -t` and makes sure the effective value
   (`sshd -T`) is really `inet`. If not, nothing is applied.
4. It reloads SSH and watches the listening sockets for up to 15 seconds:
   - **SSH not listening on IPv4:** the change is rolled back automatically.
   - **IPv6 listener still open:** you choose *roll back* or *keep*. With `-y`
     it rolls back.
5. Open sessions are not affected.

If you are connected over IPv6, the wizard warns you. With `-y`, the IPv6 step
is skipped.

## Wizard steps

1. **Welcome:** what the script will do and what it detected (OS, package
   manager, init system, fail2ban version, SSH port, SSH IPv6 state, log source,
   firewall, your IP).
2. **Ban rules:** Strict / Soft / Custom.
3. **Built-in ISP whitelist:** checklist with block and IP counts.
4. **Extra ISPs from RIPE:** by AS number.
5. **Extra whitelist entries:** any IPv4 or IPv6 address or block.
6. **Your-IP check:** offers to add your IP if it is not covered.
7. **SSH IPv6:** keep or disable. The default answer is *keep*.
8. **Summary and confirmation.**
9. **Install** with a progress bar, then a result screen.

The script uses `whiptail` if available, then `dialog`, otherwise plain text.

## Command-line options

| Option | Description |
|---|---|
| `--dry-run` | Detect and show everything, including the exact config files. Changes nothing. |
| `--uninstall` | Remove everything the script added. The fail2ban package stays installed. |
| `-y`, `--yes` | Install without questions, using defaults plus the given options. |
| `--preset=strict\|soft` | Choose a rule preset (default: `strict`). |
| `--maxretry=N` | Failed attempts before a ban. |
| `--findtime=TIME` | Time window in which attempts are counted. |
| `--bantime=TIME` | First ban length. |
| `--repeat=TIME` | Ban length for repeat offenders (e.g. `7d`, `1mo`, `99mo`). |
| `--repeat-months=N` | Same as `--repeat=Nmo`. |
| `--mode=normal\|aggressive` | sshd filter mode. |
| `--groups=a,b` | Built-in ISP whitelists: `ttnet`, `turkcell`, `vodafone`, `ttmobil`, `all`, `none`. |
| `--ignore=IP,CIDR` | Extra whitelist entries (IPv4 or IPv6). |
| `--asn=N,N` | Fetch these AS numbers' blocks from RIPE and whitelist them. |
| `--ipv6-off` | Restrict SSH to IPv4. |
| `--ipv6-keep` | Leave SSH IPv6 alone (default with `-y`). |
| `--text` | Plain-text UI instead of whiptail/dialog. |
| `--no-gauge` | Plain-text progress instead of a progress bar. |
| `-h`, `--help` | Help. |

**TIME format:** `30m`, `1h`, `12h`, `1d`, `7d`, `1w`, `1mo`, `99mo`, or a
number of seconds. Separate options such as `--maxretry` override the chosen
preset.

## Files it creates or changes

| File | When |
|---|---|
| `/etc/fail2ban/jail.d/zz-ssh-guard.local` | Always. The SSH jail. |
| `/etc/fail2ban/fail2ban.d/zz-ssh-guard.local` | Always. Sets `dbpurgeage`. |
| `/etc/ssh/sshd_config.d/00-ssh-guard-ipv4.conf` | IPv4-only SSH, if `sshd_config` has an `Include` for that directory. |
| `/etc/ssh/sshd_config` (2 lines at the top) | IPv4-only SSH, if there is no such `Include`. |
| `/etc/systemd/system/ssh.socket.d/zz-ssh-guard-ipv4.conf` | IPv4-only SSH with socket activation. |
| `/var/log/ssh-guard.log` | Log of every run (`ssh-guard-kur.log` for the Turkish version). |
| `/var/backups/ssh-guard/<timestamp>/` | Backups of the files above. |

The jail file is loaded last, so its `[sshd]` settings override any `[sshd]`
section in your `jail.local`. Your `jail.local` itself is not modified.

## Safety mechanisms

- **Dry run:** `--dry-run` writes nothing, not even the log.
- **Verified backups:** every file is backed up, and the backup is checked with
  `cksum` before the file is changed. If any backup fails, that step changes
  nothing.
- **Precise rollback:** the script records whether it *backed up* or *created*
  each file. Rollback deletes only files the script created and never touches
  files it didn't change. `sshd_config` is never deleted.
- **fail2ban config test:** the config is tested with `fail2ban-client -t`
  before restart. If the test fails, the previous files are restored.
- **SSH checks:** IPv4-only SSH is checked with `sshd -t` and `sshd -T`, then
  by checking that SSH really listens on IPv4. If not, the change is rolled
  back.
- **Ctrl+C:** unfinished changes are rolled back, and the script tells you
  exactly what was rolled back and what stayed. If the fail2ban part had
  already finished, it stays installed on purpose and you are told so.
- **IPv6 failure:** if the IPv6 step fails after fail2ban was installed, you
  get a separate warning: fail2ban is active, SSH is unchanged.

## Uninstall

```bash
sudo bash ssh-guard.sh --uninstall
```

This removes the script's fail2ban and SSH files and reloads the services. It
backs up the removed files first. If removing the SSH lines would leave an
invalid sshd config (`sshd -t` fails), SSH is restored to its previous working
state and is **not** reloaded. The fail2ban package itself stays installed.

## If you lock yourself out

1. Log in through your provider's web console (VNC/KVM).
2. Unban your IP:
   ```bash
   fail2ban-client set sshd unbanip <YOUR_IP>
   ```
   or stop fail2ban temporarily: `systemctl stop fail2ban`.
3. To see bans and their expiry times (fail2ban 0.11+):
   ```bash
   fail2ban-client get sshd banip --with-time
   ```

## Supported platforms

| Family | Package manager | Notes |
|---|---|---|
| Debian, Ubuntu, Mint | `apt-get` | |
| RHEL, AlmaLinux, Rocky, CentOS, Oracle Linux | `dnf` / `yum` | EPEL is enabled automatically |
| Fedora | `dnf` | |
| openSUSE, SLES | `zypper` | |
| Arch, Manjaro | `pacman` | |
| Alpine | `apk` | Needs a syslog service; started automatically with OpenRC |

- **Init systems:** systemd (including socket activation), OpenRC, SysV.
- **Firewall backends:** firewalld (`firewallcmd-ipset`), nftables, iptables.
  If none is found, nftables is installed.
- **Requirements:** bash 4+, root, OpenSSH server. For the IPv6 checks, `ss`
  or `netstat`. For RIPE lookups, `curl` or `wget`.

All of this is support **by design**. None of these platforms has been tested;
see the warning at the top.

## Known limitations

- **Untested.** See the warning at the top.
- **ISP data may be inaccurate.** See the caution under
  [ISP whitelist](#isp-whitelist).
- **The built-in lists are IPv4 only.** Use `--asn` or `--ignore` for IPv6.
- **A whitelist is a trade-off.** Whitelisting millions of addresses means an
  attacker inside those networks (for example a compromised home router) is
  never banned.
- **Large AS lists** (thousands of prefixes) make `ignoreip` long. This is
  fine for fail2ban, but the config file gets big.
- **fail2ban older than 0.11:** the `recidive` fallback reads
  `/var/log/fail2ban.log`, so log rotation can make it forget older bans.
- **Only the SSH jail** is configured.
- **No `logrotate` entry** is created for the script's log file. It only grows
  by a few KB per run.

## Editing the ISP lists

The lists are near the top of `ssh-guard.sh`:

```bash
GROUP_ORDER=(ttnet turkcell vodafone ttmobil)
G_LABEL[ttnet]="Türk Telekom / TTNET (fixed line)"
G_CIDRS[ttnet]="78.160.0.0/11 81.212.0.0/14 ..."

ASN_ORDER=(superonline turknet vodafonenet)
A_LABEL[superonline]="Turkcell Superonline (fixed line)"; A_ASN[superonline]=34984
```

To add a group, add an ID to `GROUP_ORDER` (or `ASN_ORDER`) and define its
label and blocks (or AS number). If you use both versions, make the same
change in `ssh-guard-kur.sh` too.

## License

Copyright (C) 2026 snipeTR

This project is licensed under the **GNU Affero General Public License v3.0
or later** (AGPL-3.0-or-later). See [LICENSE](LICENSE).

In short: you may use, modify and share it. If you distribute it, or let
others use a modified version over a network, you must make your source
code available under the same license.
