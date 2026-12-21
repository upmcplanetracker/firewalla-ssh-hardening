# Configuration

## Files

| Path | Lifetime | Purpose |
|---|---|---|
| `~/.firewalla/config/post_main.d/ssh-hardening.sh` | persistent | Run by Firewalla on every boot |
| `/etc/ssh/sshd_config.d/00-firewalla-ssh-hardening.conf` | until reboot (overlay) | Generated policy |
| `Include /etc/ssh/sshd_config.d/*.conf` on line 1 of `/etc/ssh/sshd_config` | until reboot | Firewalla's config lacks it. sshd uses the first value it reads, so the Include must come first |
| `/usr/local/sbin/firewalla-ssh-hardening` | until reboot | Root-owned copy that the watchdog runs |
| `/run/systemd/system/firewalla-ssh-hardening.{service,path,timer}` | until reboot | Watchdog |

Firewalla's root filesystem is an overlay that resets on reboot and firmware update. Everything except the `post_main.d` copy is recreated on each boot.

## Policy

Each list is in preference order and filtered by `ssh -Q` to what the local OpenSSH supports. Newer algorithms switch on automatically when Firewalla's firmware ships a newer OpenSSH.

| Directive | Value | Notes |
|---|---|---|
| `KexAlgorithms` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512(@openssh.com)`, `curve25519-sha256(@libssh.org)`, `diffie-hellman-group16/18-sha512` | PQ hybrids first. ML-KEM needs OpenSSH 9.9+. The classical algorithms are kept only as a fallback for older clients |
| `Ciphers` | `chacha20-poly1305`, `aes256/128-gcm`, `aes256/192/128-ctr` | No CBC, no 3DES |
| `MACs` | `hmac-sha2-256/512-etm`, `umac-128-etm` | Encrypt-then-MAC only, no SHA-1 |
| `HostKeyAlgorithms` | `ssh-ed25519`, `rsa-sha2-512/256` | No NIST ECDSA, no `ssh-rsa` (SHA-1) |
| `PubkeyAcceptedAlgorithms` | `ssh-ed25519`, `sk-ssh-ed25519`, `rsa-sha2-512/256` | **Guarded** (see below) |
| `RequiredRSASize` | `3072` | **Guarded**. Needs OpenSSH 9.1+ |
| `MaxStartups` | `10:30:60` | DHEat mitigation |
| `PerSourceMaxStartups` / `PerSourceNetBlockSize` | `3` / `32:128` | DHEat mitigation, per source. Needs OpenSSH 9.8+ |

To change the policy, edit the `PREF_*` arrays and `MIN_RSA_BITS` at the top of the script, then re-run `apply`.

## Lockout guards

- **Key gate:** `apply` and `enforce` (and `install.sh`) **stop without changing anything** unless `pi` has at least one ED25519, ED25519-SK or RSA ≥ 3072 key in `/home/pi/.ssh/authorized_keys`. They log the reason and print the steps for creating a key. This only checks that a key is present, not that you hold the matching private key, so always test a new login.
- **Key types:** If any key in `/home/pi/.ssh/authorized_keys` or `/root/.ssh/authorized_keys` is ECDSA, DSA or another non-policy type, `PubkeyAcceptedAlgorithms` is left out.
- **RSA size:** If any authorized RSA key, or the RSA host key, is under 3072 bits, `RequiredRSASize` is left out.
- **Live re-check:** The watchdog watches `authorized_keys`. Adding a non-policy key relaxes the matching directive automatically.
- **Unsupported directives:** Each optional directive is tested with `sshd -t -o …` first and dropped if this sshd doesn't accept it.
- **Validation:** If `sshd -t` rejects the new config, both files are restored from backup and sshd is not reloaded.
- **Passwords:** Password login is **not** changed. Firewalla's app-managed SSH password still works.

Run `ssh-hardening.sh preflight` to see each key's verdict (`OK` / `WEAK` / `BLOCK`).

## Password login

`apply` (interactive), `check` and `preflight` print a note if `PasswordAuthentication` or `KbdInteractiveAuthentication` is still `yes`. The script **never changes them**, for these reasons:

- **Lockout.** With key-only login, losing your key or having `authorized_keys` wiped can leave reflashing as the only way back in.
- **Firewalla Remote Support.** Turning on Remote Support in the app shows a one-time credential that you give to support. Firewalla says there is no permanent support connection, and the credential resets when you turn the feature off. Using Remote Support also resets the `pi` SSH password ([Firewalla: Remote Support](https://help.firewalla.com/hc/en-us/articles/115004705654-Tutorial-Support), [Firewalla: SSH access](https://help.firewalla.com/hc/en-us/articles/115004397274)). Firewalla doesn't document exactly how that credential is checked on the box. The password reset suggests password-based SSH over a tunnel, so disabling passwords will likely break Remote Support. This script doesn't touch the Remote Support mechanism, and it can't promise to block or allow it.
- **Existing mitigations.** Firewalla rotates the `pi` password on reboot. This script also rate-limits unauthenticated connections.

If you still want key-only login, add your own `post_main.d` script that writes a drop-in that sorts **after** `00-` (for example, `10-no-passwords.conf` with `PasswordAuthentication no` and `KbdInteractiveAuthentication no`). Test a new key login before you log out. Reverse it before asking Firewalla for Remote Support.

## Watchdog

- `firewalla-ssh-hardening.path` fires when `sshd_config`, `sshd_config.d/` or either `authorized_keys` file changes.
- `firewalla-ssh-hardening.timer` fires 5 minutes after boot, then hourly.
- Both run `enforce`. It is idempotent: sshd is reloaded only when something actually changed.

## Modes and exit codes

```
ssh-hardening.sh [apply|enforce|check|preflight|remove|-h]
```
| Mode | Effect |
|---|---|
| `apply` (default) | `enforce` + install watchdog. Used by `post_main.d` |
| `enforce` | Fix drift → `sshd -t` → reload → verify. Used by the watchdog |
| `check` | Read-only. Compares every policy line with `sshd -T` |
| `preflight` | Read-only. Lists key verdicts |
| `remove` | Removes the drop-in and watchdog for this boot. Delete the `post_main.d` file (or run `uninstall.sh`) to make it permanent |

| Exit | Meaning |
|---|---|
| 0 | OK |
| 1 | `sshd -t` failed, rolled back |
| 2 | Effective config ≠ policy (something earlier in the config overrides it) |
| 3 | Usage or environment error |
| 4 | Key gate: no policy-compatible key for `pi` (nothing applied) |

The script re-runs itself with `sudo -n` when started as `pi`.

## Verify from a client

```bash
ssh -vv pi@<firewalla-ip> exit 2>&1 | grep -E 'kex: algorithm|host key algorithm|cipher:'
nmap --script ssh2-enum-algos -p22 <firewalla-ip>      # or: ssh-audit <firewalla-ip>
```
Expect `kex: algorithm: mlkem768x25519-sha256` or `sntrup761x25519-sha512…`.

## Troubleshooting

- Logs: `journalctl -t firewalla-ssh-hardening`
- `RequiredRSASize` missing from `check` output → a sub-3072 RSA key is present (run `preflight`), or OpenSSH is older than 9.1.
- `PerSource*` missing → OpenSSH is older than 9.8.
- Watchdog state: `systemctl status firewalla-ssh-hardening.path firewalla-ssh-hardening.timer`
