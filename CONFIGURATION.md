# Configuration

## Files

| Path | Lifetime | Purpose |
|---|---|---|
| `~/.firewalla/config/post_main.d/ssh-hardening.sh` | persistent | Run by Firewalla on every boot |
| `/etc/ssh/sshd_config.d/00-firewalla-ssh-hardening.conf` | until reboot (overlay) | Generated policy |
| `Include /etc/ssh/sshd_config.d/*.conf` on line 1 of `/etc/ssh/sshd_config` | until reboot | Firewalla's config lacks it. sshd uses the first value it reads, so the Include must come first |
| `/usr/local/sbin/firewalla-ssh-hardening` | until reboot | Root-owned copy that the watchdog runs |
| `/run/systemd/system/firewalla-ssh-hardening.{service,path,timer}` | until reboot | Watchdog |
| `/run/firewalla-ssh-hardening.include-added` | until reboot | Marker. It exists only if the script **added** the Include line, so `remove` takes out only what it added |
| `~/.ssh/authorized_keys.orig-ssh-hardening` | persistent | **Pristine copy**, taken the first time the script runs (`apply` or `fix-crlf`). Never overwritten or rotated. `uninstall.sh` restores it |
| `~/.ssh/authorized_keys.bak-*` | persistent | Rotated backups (newest `BACKUP_KEEP` kept) |
| `~/.firewalla/config/ssh-hardening.passwords` | persistent | Saved `passwords off` setting |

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

Run `ssh-hardening.sh preflight` to see each key's verdict (`OK` / `WEAK` / `BLOCK`), fingerprint and comment, with duplicates flagged. Use the fingerprint to find a weak key on your client (`ssh-keygen -lf ~/.ssh/id_rsa.pub`) before you remove its line.

## Password login

Password login is left **on** by default. `preflight` and `passwords status` print a note while it's enabled, and `check` shows the `passwordauthentication` line. Think about these points before you turn it off:

- **Lockout.** With key-only login, losing your key or having `authorized_keys` wiped can leave reflashing as the only way back in.
- **Firewalla Remote Support.** Turning on Remote Support in the app shows a one-time credential that you give to support. Firewalla says there is no permanent support connection, and the credential resets when you turn the feature off. Using Remote Support also resets the `pi` SSH password ([Firewalla: Remote Support](https://help.firewalla.com/hc/en-us/articles/115004705654-Tutorial-Support), [Firewalla: SSH access](https://help.firewalla.com/hc/en-us/articles/115004397274)). Firewalla doesn't document exactly how that credential is checked on the box. The password reset suggests password-based SSH over a tunnel, so disabling passwords will likely break Remote Support. This script doesn't touch the Remote Support mechanism, and it can't promise to block or allow it.
- **Existing mitigations.** Firewalla rotates the `pi` password on reboot. This script also rate-limits unauthenticated connections.

### Toggle (safety valve)

```bash
ssh-hardening.sh passwords status        # configured vs. effective
ssh-hardening.sh passwords off           # warns, then asks you to type 'disable'
ssh-hardening.sh passwords off --yes     # non-interactive
ssh-hardening.sh passwords on            # restore Firewalla's default
```

- `off` is refused unless `pi` has a policy-compatible key (the key gate). It sets `PasswordAuthentication no` and `KbdInteractiveAuthentication no` (or `ChallengeResponseAuthentication no` on older OpenSSH).
- The choice is saved in `~/.firewalla/config/ssh-hardening.passwords`, so it survives reboots and firmware updates.
- **Auto-revert:** If `pi`'s last usable key disappears while passwords are off, the watchdog removes the drop-in and turns password login back on. It logs this at `crit`. Once a key comes back, `off` is re-applied.
- Run `passwords on` **before** requesting Firewalla Remote Support.
- Keep your current session open and test a new key login before you log out.

## CRLF line endings and backups

Keys pasted from Windows can leave `\r` at the end of `authorized_keys` lines. sshd still accepts them, but edits like `sed '/comment$/d'` silently miss those lines. `preflight` reports any file that contains them.

`fix-crlf` handles each `authorized_keys` file that has CRs:
1. It copies the file to `authorized_keys.bak-YYYYMMDD-HHMMSS`, keeping owner and mode.
2. It strips the `\r` characters in place with an atomic rewrite.
3. It keeps only the newest **`BACKUP_KEEP`** (default **7**) `authorized_keys.bak-*` files, sorted by modification time. That includes backups you made by hand with the same prefix.

To change the limit, edit `readonly BACKUP_KEEP=${BACKUP_KEEP:-7}` near the top of the script. `sudo` strips environment variables, so `BACKUP_KEEP=N ./ssh-hardening.sh …` only takes effect when run as root. Values below 1 are rejected.

The script makes no other persistent backups. The rollback copies of `sshd_config` are temporary and deleted on exit.

## Uninstall and restoring originals

```bash
./uninstall.sh              # remove hardening, then offer to restore authorized_keys
./uninstall.sh --yes        # restore without prompting
./uninstall.sh --keep-keys  # remove hardening, leave authorized_keys as it is now
```

1. **sshd:** removes the drop-in and watchdog. It removes the `Include` line only if the script added it (tracked by the `/run` marker), then reloads sshd. Firewalla also resets `/etc` to stock at the next reboot anyway.
2. **authorized_keys:** restores `authorized_keys.orig-ssh-hardening`, the copy taken before this script changed anything.
   - It first prints how many lines were added since install (these will be dropped) and how many were removed (these will come back).
   - The current file is saved as a rotated `.bak-*` first, so keys added since install can be recovered.
   - Once restored, the `.orig` copy is deleted.
3. **Persistent state:** deletes the `passwords` setting and the `post_main.d` script, so nothing re-applies at boot.

**Installed before pristine copies existed?** The first run of the new version snapshots `authorized_keys` **as it is at that moment**. If you already have an earlier hand-made backup that is the real original, seed the snapshot with it **before** updating:
```bash
cp -p ~/.ssh/authorized_keys.bak-<date> ~/.ssh/authorized_keys.orig-ssh-hardening
```

## Watchdog

- `firewalla-ssh-hardening.path` fires when `sshd_config`, `sshd_config.d/` or either `authorized_keys` file changes.
- `firewalla-ssh-hardening.timer` fires 5 minutes after boot, then hourly.
- Both run `enforce`. It is idempotent: sshd is reloaded only when something actually changed.

## Modes and exit codes

```
ssh-hardening.sh [apply|enforce|check|preflight|fix-crlf|restore-keys [--yes]|remove|passwords on|off|status [--yes]|-h]
```
| Mode | Effect |
|---|---|
| `apply` (default) | `enforce` + install watchdog. Used by `post_main.d` |
| `enforce` | Fix drift → `sshd -t` → reload → verify. Used by the watchdog |
| `check` | Read-only. Compares every policy line with `sshd -T` |
| `preflight` | Read-only. Lists key verdicts |
| `fix-crlf` | Strips Windows `\r` line endings from `authorized_keys` after making a rotated backup (see below) |
| `restore-keys [--yes]` | Puts back `authorized_keys.orig-ssh-hardening`. Shows lines added and removed, asks first, and saves the current file as a rotated backup |
| `passwords on\|off\|status [--yes]` | Toggle password login (see above) |
| `remove` | Removes the drop-in, the watchdog and (if the script added it) the Include line, then reloads sshd, for this boot only. `uninstall.sh` makes it permanent |

| Exit | Meaning |
|---|---|
| 0 | OK |
| 1 | `sshd -t` failed, rolled back |
| 2 | Effective config ≠ policy (something earlier in the config overrides it) |
| 3 | Usage or environment error |
| 4 | Key gate: no policy-compatible key for `pi` (nothing applied) |
| 5 | `passwords off` aborted (not confirmed, or no terminal without `--yes`) |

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
