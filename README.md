# firewalla-ssh-hardening

Locks the Firewalla's SSH server to post-quantum hybrid key exchange and modern-only crypto. The settings are re-applied on every boot, after firmware updates and whenever `sshd_config` changes.

> ⚠️ **AI notice:** This project was written by [Claude](https://claude.ai) (Anthropic) with human review and on-device testing. Read the script before you run it as root on your network's gateway.

## Why

- **Harvest now, decrypt later.** Captured SSH traffic can be decrypted later if a quantum computer ever breaks classical key exchange. Hybrid PQ key exchange (`mlkem768x25519`, `sntrup761x25519`) closes that gap today. OpenSSH 10.1+ clients now warn when a server doesn't offer PQ.
- **NIST's timeline.** NIST IR 8547 deprecates quantum-vulnerable public-key algorithms and sets 2035 as the target for completing the federal migration.
- **Firewalla resets `/etc` on reboot and updates**, so a hand edit to `sshd_config` doesn't last. This script runs from `post_main.d` and also installs a watchdog that re-applies the settings whenever they drift.

## Requirements

- **Key-based SSH login for `pi` must already work.** `install.sh`, `apply` and `enforce` all stop, change nothing and print setup steps if there is no ED25519 or RSA ≥ 3072 key in `~/.ssh/authorized_keys`:
  ```bash
  # on your computer
  ssh-keygen -t ed25519
  ssh-copy-id pi@<firewalla-ip>
  ssh pi@<firewalla-ip>   # must log in without the password
  ```
- Your SSH client should be OpenSSH 9.0+ so it negotiates the PQ key exchange.
- Password login stays **on** by default. `ssh-hardening.sh passwords off|on` toggles it, with a lockout warning and an automatic revert if your key disappears. Turning it off likely breaks Firewalla Remote Support. See [CONFIGURATION.md](CONFIGURATION.md#password-login).

## Install

On the Firewalla, as `pi`:
```bash
git clone https://github.com/upmcplanetracker/firewalla-ssh-hardening.git
cd firewalla-ssh-hardening && ./install.sh
```
This copies the script to `~/.firewalla/config/post_main.d/ssh-hardening.sh`, applies it and verifies it. **Keep your current session open** and test a new login before you close it.

Check status anytime: `~/.firewalla/config/post_main.d/ssh-hardening.sh check`
Uninstall: `./uninstall.sh` removes the hardening and offers to restore your original `authorized_keys` (a copy saved on first install). See [CONFIGURATION.md](CONFIGURATION.md#uninstall-and-restoring-originals).

Policy, safety guards, modes, exit codes and troubleshooting: **[CONFIGURATION.md](CONFIGURATION.md)**.

## References

- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, Oct 2026): <https://csrc.nist.gov/pubs/ir/8547/final>
- NIST announcement: <https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography>
- NIST FIPS 203, ML-KEM: <https://csrc.nist.gov/pubs/fips/203/final>
- OpenSSH, *Post-Quantum Cryptography*: <https://www.openssh.com/pq.html>

## License

MIT
