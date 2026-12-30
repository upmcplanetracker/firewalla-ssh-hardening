# firewalla-ssh-hardening

Locks the Firewalla's SSH server to post-quantum hybrid key exchange and modern-only crypto. The settings are re-applied on every boot, after firmware updates and whenever `sshd_config` or `authorized_keys` changes, and it can [send you an alert](CONFIGURATION.md#alerts) when that happens. Your original `authorized_keys` is kept so uninstalling can put it back.

> ⚠️ **AI notice:** This project was written by [Claude](https://claude.ai) (Anthropic) with human review and on-device testing. Read the script before you run it as root on your network's gateway.

## Why

- **Harvest now, decrypt later.** Captured SSH traffic can be decrypted later if a quantum computer ever breaks classical key exchange. Hybrid PQ key exchange (`sntrup761x25519` today, `mlkem768x25519` once Firewalla ships OpenSSH 9.9+) closes that gap. OpenSSH 10.1+ clients now warn when a server doesn't offer PQ.
- **NIST's timeline.** NIST IR 8547 deprecates quantum-vulnerable public-key algorithms and sets 2035 as the target for completing the federal migration.
- **Firewalla resets `/etc` on reboot and updates**, so a hand edit to `sshd_config` doesn't last. This script runs from `post_main.d` and also installs a watchdog that re-applies the settings whenever they drift.

## Requirements

- **Key-based SSH login for `pi` must already work.** The installer and the script stop, change nothing and print these steps if `~/.ssh/authorized_keys` has no ED25519 (or RSA ≥ 3072) key:
  ```bash
  # on your computer
  ssh-keygen -t ed25519
  ssh-copy-id pi@<firewalla-ip>
  ssh pi@<firewalla-ip>   # must log in without the password
  ```
- Your SSH client should be OpenSSH 9.0+ so it negotiates the PQ key exchange.

## Install

On the Firewalla, as `pi`:
```bash
git clone https://github.com/upmcplanetracker/firewalla-ssh-hardening.git
cd firewalla-ssh-hardening && ./install.sh
```
This saves a pristine copy of `authorized_keys`, copies the script to `~/.firewalla/config/post_main.d/`, applies it and verifies it. **Keep your current session open** and test a new login before you close it.

**Update:** `git pull && ./install.sh`

## Everyday commands

```bash
S=~/.firewalla/config/post_main.d/ssh-hardening.sh
$S check              # policy in effect + watchdog running? (exit 0 ok, 2 policy, 6 watchdog)
$S preflight          # your keys: OK / WEAK / BLOCK, duplicates, Windows line endings
$S fix-crlf           # strip Windows line endings from authorized_keys (keeps 7 backups)
$S test-alert         # alerts through ntfy when the watchdog had to step in: see CONFIGURATION.md
$S passwords status   # password login is left ON by default; `passwords off|on` toggles it
```
Turning passwords off can lock you out and will likely break Firewalla Remote Support. Read [Password login](CONFIGURATION.md#password-login) first.

## Notes for today's Firewalla (OpenSSH 8.9)

- PQ key exchange is `sntrup761x25519`. ML-KEM switches on by itself after a firmware update to OpenSSH 9.9+.
- sshd 8.9 can't enforce a minimum RSA key size, so the script **accepts only ED25519 user keys unless an RSA key is in `authorized_keys`**. Adding one turns RSA back on automatically.

## Changing settings

Copy `ssh-hardening.conf.example` to `~/.firewalla/config/ssh-hardening.conf`, edit it, and it is applied by itself; `$S check` shows if a value was refused. This file survives updates and reboots. You can also edit the `USER SETTINGS` block at the top of `ssh-hardening.sh` and re-run `./install.sh`. Details: [Changing settings](CONFIGURATION.md#changing-settings).

## Uninstall

```bash
./uninstall.sh              # removes the hardening, offers to restore your original authorized_keys
./uninstall.sh --keep-keys  # removes the hardening, leaves authorized_keys alone
```
Details: [Uninstall and restoring originals](CONFIGURATION.md#uninstall-and-restoring-originals).

Full policy, safety guards, modes, exit codes and troubleshooting: **[CONFIGURATION.md](CONFIGURATION.md)**.

## References

- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, Oct 2026): <https://csrc.nist.gov/pubs/ir/8547/final>
- NIST announcement: <https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography>
- NIST FIPS 203, ML-KEM: <https://csrc.nist.gov/pubs/fips/203/final>
- OpenSSH, *Post-Quantum Cryptography*: <https://www.openssh.com/pq.html>

## Related Firewalla repos

- [firewalla-unbound-blocktop: dashboard of what Unbound blocks](https://github.com/upmcplanetracker/firewalla-unbound-blocktop)
- [firewalla-nts-top: dashboard and editor for the NTS time setup](https://github.com/upmcplanetracker/firewalla-nts-top)
- [ntpd-rs-nts-for-firewalla: encrypted time (NTS) and NTP intercept](https://github.com/upmcplanetracker/ntpd-rs-nts-for-firewalla)
- [firewalla-huge-blocklists: big blocklists for Unbound](https://github.com/upmcplanetracker/firewalla-huge-blocklists)
- [firewalla-unbound-DoT-config: DNS-over-TLS for Unbound](https://github.com/upmcplanetracker/firewalla-unbound-DoT-config)

## Hobby project

I'm a hobbyist. This isn't meant for sale, and I never intend to make money from this repository. No thanks needed: I'm not doing this for attention.

## License

MIT
