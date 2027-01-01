# Configuration

- [Files](#files)
- [Policy](#policy)
- [NIST mode](#nist-mode)
- [Changing settings](#changing-settings)
- [Lockout guards](#lockout-guards)
- [Password login](#password-login)
- [CRLF line endings and backups](#crlf-line-endings-and-backups)
- [Uninstall and restoring originals](#uninstall-and-restoring-originals)
- [Watchdog](#watchdog)
- [Alerts](#alerts)
- [Interrupted runs](#interrupted-runs)
- [Modes and exit codes](#modes-and-exit-codes)
- [Verify from a client](#verify-from-a-client)
- [Troubleshooting](#troubleshooting)
- [Running the tests](#running-the-tests)

## Files

| Path | Lifetime | Purpose |
|---|---|---|
| `~/.firewalla/config/post_main.d/ssh-hardening.sh` | persistent | Run by Firewalla on every boot. `install.sh` copies it here, overwriting any earlier copy |
| `~/.firewalla/config/ssh-hardening.conf` | persistent | **Your overrides** (optional). See [Changing settings](#changing-settings) |
| `~/.firewalla/config/ssh-hardening-notify.conf` | persistent | Where [alerts](#alerts) go (optional) |
| `~/.firewalla/config/ssh-hardening.passwords` | persistent | Saved `passwords off` setting |
| `~/.firewalla/config/ssh-hardening.nist` | persistent | Saved `nist on` setting |
| `~/.firewalla/config/ssh-hardening_host_ecdsa384_key` | persistent | P-384 host key for [NIST mode](#nist-mode), readable only by root. Kept outside `/etc`, so it stays the same after a reboot |
| `~/.ssh/authorized_keys.orig-ssh-hardening` | persistent | **Pristine copy**, taken the first time the script runs (`apply` or `fix-crlf`). Never overwritten or rotated. `uninstall.sh` restores it |
| `~/.ssh/authorized_keys.bak-*` | persistent | Rotated backups (newest `BACKUP_KEEP` kept) |
| `/etc/ssh/sshd_config.d/00-firewalla-ssh-hardening.conf` | until reboot (overlay) | Generated policy. **Don't edit it**: it's regenerated on every boot and whenever it drifts |
| `Include /etc/ssh/sshd_config.d/*.conf` on line 1 of `/etc/ssh/sshd_config` | until reboot | Firewalla's config lacks it. sshd uses the first value it reads, so the Include must come first |
| `/usr/local/sbin/firewalla-ssh-hardening` | until reboot | Root-owned copy that the watchdog runs |
| `/run/systemd/system/firewalla-ssh-hardening.{service,path,timer}` | until reboot | Watchdog |
| `/run/firewalla-ssh-hardening.reload-pending` | until reboot | Marker. Exists only while the config is written but sshd hasn't been reloaded on it. The next run then reloads it |
| `/run/firewalla-ssh-hardening.include-added` | until reboot | Marker. It exists only if the script **added** the Include line, so `remove` takes out only what it added |

Firewalla's root filesystem is an overlay that resets on reboot and firmware update. Everything in `/etc`, `/usr/local` and `/run` is recreated on each boot by the `post_main.d` copy.

## Policy

Each list is in preference order and filtered by `ssh -Q` to what the local OpenSSH supports. Newer algorithms switch on automatically when Firewalla's firmware ships a newer OpenSSH. At the time of writing, the Firewalla Gold Plus ships **OpenSSH 8.9p1** (Ubuntu 22.04 base).

| Directive | Value | On OpenSSH 8.9 (Firewalla today) |
|---|---|---|
| `KexAlgorithms` | `mlkem768x25519-sha256`, `sntrup761x25519-sha512(@openssh.com)`, `curve25519-sha256(@libssh.org)`, `diffie-hellman-group16/18-sha512` | `sntrup761x25519` (PQ hybrid) is first. ML-KEM needs 9.9+ and is added automatically when available. Classical algorithms are kept only as a fallback for older clients |
| `Ciphers` | `chacha20-poly1305`, `aes256/128-gcm`, `aes256/192/128-ctr` | All active. No CBC, no 3DES |
| `MACs` | `hmac-sha2-256/512-etm`, `umac-128-etm` | All active. Encrypt-then-MAC only, no SHA-1 |
| `HostKeyAlgorithms` | `ssh-ed25519`, `ssh-mldsa44-ed25519`, `rsa-sha2-512/256` | Active, without ML-DSA (needs 10.4+). The ECDSA host key stays on disk but is never offered. No `ssh-rsa` (SHA-1) |
| `PubkeyAcceptedAlgorithms` | `ssh-ed25519`, `ssh-mldsa44-ed25519`, `sk-ssh-ed25519`, `ecdsa-sha2-nistp384/521`, `rsa-sha2-512/256` | **RSA is included only if needed** (`ALLOW_RSA_PUBKEYS=auto`): left out when no RSA user keys are present. **Guarded** (see below) |
| `RequiredRSASize` | `MIN_RSA_BITS` (3072) | Not available (needs 9.1+). Skipped and logged |
| `MaxStartups` | `10:30:60` | Active. DHEat mitigation |
| `PerSourceMaxStartups` / `PerSourceNetBlockSize` | `3` / `32:128` | Active. Upstream added these in 9.8 and Ubuntu backported them. Each optional directive is probed, so it's used wherever it exists |

**Why RSA is dropped automatically:** sshd 8.9 can't enforce a minimum RSA key size. With `ALLOW_RSA_PUBKEYS=auto`, RSA user keys are accepted only when sshd can enforce `RequiredRSASize`, or when an RSA key is actually in `authorized_keys` (so nobody is locked out). If someone later adds an RSA key, the watchdog sees the change and turns RSA back on.

**Post-quantum keys:** OpenSSH 10.4 added `ssh-mldsa44-ed25519`, which signs with ML-DSA and ED25519 together. The policy already accepts it for user and host keys and treats it like ED25519, so it can be used as soon as Firewalla ships an OpenSSH that has it. Until then, **keep an ECDSA P-384 or ED25519 key**: sshd 8.9 skips ML-DSA lines in `authorized_keys`, so such a key can't log in and doesn't count for the key gate. The part that matters today, the key exchange, is already post-quantum with `sntrup761x25519`.

## NIST mode

On December 30, 2026 NIST [moved up its schedule](https://csrc.nist.gov/projects/crypto-transitions) for retiring algorithms that aren't post-quantum:

| When | What |
|---|---|
| Now | Curves under 384 bits (ED25519, P-256, X25519) are deprecated |
| After 2027 | They are disallowed |
| After 2028 | RSA, P-384 and larger curves are deprecated |
| After 2032 | Everything that isn't post-quantum is planned to be disallowed |

```bash
ssh-hardening.sh nist check             # read-only report; exit 0 if nothing deprecated is in use, else 2
ssh-hardening.sh nist check --offline   # the same without asking GitHub
ssh-hardening.sh nist on                # warns, then asks you to type 'enforce' (--yes: don't ask)
ssh-hardening.sh nist off               # back to the normal policy
```

**Where the rules come from:** the script can't read NIST's website. A person puts NIST's changes into the script, with their date. `nist check` asks GitHub for the date of the rules in this repo, and says so if yours are older. It reads only that date and runs nothing. To update: `git pull && ./install.sh`.

### What `nist on` changes

| | NIST mode | Today's Firewalla (OpenSSH 8.9) |
|---|---|---|
| `KexAlgorithms` | ML-KEM, `sntrup761x25519`, `ecdh-sha2-nistp384/521`, `diffie-hellman-group16/18` | No ML-KEM (needs 9.9+) |
| `HostKeyAlgorithms` | ML-DSA, `ecdsa-sha2-nistp384`, RSA | No ML-DSA |
| `PubkeyAcceptedAlgorithms` | ML-DSA, `ecdsa-sha2-nistp384/521`, `sk-ecdsa-sha2-nistp384`, RSA | No ML-DSA or P-384 security keys |

- These lists replace `PREF_KEX`, `PREF_HOSTKEY` and `PREF_PUBKEY` from `ssh-hardening.conf`. Ciphers, MACs and everything else stay as they are.
- **This isn't NIST or FIPS compliance.** `sntrup761x25519` isn't a NIST algorithm. It stays first because it is the only post-quantum key exchange OpenSSH 8.9 has, and P-384 alone wouldn't protect recorded traffic from a future quantum computer. ChaCha20-Poly1305 and UMAC aren't NIST algorithms either.
- **sshd 8.9 can't refuse short RSA keys.** If you use an RSA key of 3072 bits or more, remove shorter ones from `authorized_keys` yourself.

### Turning it on

1. On each computer, make a P-384 key and copy it over:
   ```bash
   ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_firewalla_p384
   ssh-copy-id -i ~/.ssh/id_firewalla_p384.pub pi@<firewalla-ip>
   ssh -i ~/.ssh/id_firewalla_p384 -o IdentitiesOnly=yes pi@<firewalla-ip>   # must log in without the password
   ```
2. On the Firewalla, run `ssh-hardening.sh nist on`. It lists the keys that will stop working. **Keep the session open.**
3. Clients now say `REMOTE HOST IDENTIFICATION HAS CHANGED` and refuse to connect, because the Firewalla shows a new P-384 host key. On each, run `ssh-keygen -R <firewalla-ip>`, connect again and compare the fingerprint with the one `nist on` printed. `nist off` changes the host key back, with the same effect.

### Lockout guards

- `nist on` is refused (exit 4) unless `pi` has a P-384, P-521, ML-DSA or RSA ≥ `MIN_RSA_BITS` login key. It can't tell whether you hold the private key, so test a new login.
- **It pauses itself:** if the last such key disappears, the normal policy is used again, so an ED25519 key still in `authorized_keys` works. The watchdog sends an [alert](#alerts), and NIST mode resumes when there is a newer key.
- If `nist on` fails, it is not saved.
- It is refused (exit 3) if the installed watchdog copy is another version, which would undo it. Run `./install.sh` first.

## Changing settings

The adjustable settings are listed in the `USER SETTINGS` block at the top of `ssh-hardening.sh`:

| Setting | Default | Meaning |
|---|---|---|
| `ALLOW_RSA_PUBKEYS` | `auto` | `auto` as described above. `yes` always allows RSA (any size on OpenSSH < 9.1). `no` never allows RSA, but is ignored unless `pi` has a key of another accepted type |
| `MIN_RSA_BITS` | `3072` | `RequiredRSASize` (9.1+) and preflight's `WEAK` threshold. 2048 to 16384 |
| `BACKUP_KEEP` | `7` | Number of `authorized_keys.bak-*` backups kept. 1 to 9999 |
| `PREF_KEX`, `PREF_CIPHERS`, `PREF_MACS`, `PREF_HOSTKEY`, `PREF_PUBKEY` | see Policy | Algorithm lists in preference order. Unsupported entries are dropped automatically |

**Option 1 (recommended): an override file.** It survives `git pull`, `./install.sh`, reboots and firmware updates.
```bash
cp ssh-hardening.conf.example ~/.firewalla/config/ssh-hardening.conf
nano ~/.firewalla/config/ssh-hardening.conf          # uncomment / edit lines
~/.firewalla/config/post_main.d/ssh-hardening.sh enforce
~/.firewalla/config/post_main.d/ssh-hardening.sh check   # first line: "config: N override(s) from …"
```
- The format is `KEY=value`, with lists space- or comma-separated and `#` starting a comment. Windows line endings are fine.
- The file is **parsed, never executed**. Only the keys above are accepted.
- Unknown keys are ignored with a warning. An invalid value (or a list this OpenSSH supports nothing of) is refused: **that key's default is used, the hardening is still applied**, the error names the key and `apply`/`enforce`/`check` exit 3. A typo therefore can't leave the box unhardened after a reboot, or block `passwords on` and `remove`.

**Option 2: edit the script defaults.** Edit the `USER SETTINGS` block in your clone's `ssh-hardening.sh`, then re-run `./install.sh`, which copies it into `post_main.d`. Local edits block `git pull`, so run `git stash` → `git pull` → `git stash pop` first. Don't edit the `post_main.d` copy directly: the next `./install.sh` overwrites it.

**Your own sshd settings** (e.g. `AllowUsers`) can go in a separate `post_main.d` script that writes another file into `/etc/ssh/sshd_config.d/`. sshd uses the **first** value it reads, and `00-firewalla-ssh-hardening.conf` sorts first, so your file can only add directives this script doesn't set. The only exception is password login: use `passwords off|on`.

## Lockout guards

- **Key gate:** `apply` and `enforce` (and `install.sh`) **stop without changing anything** unless `pi` has at least one ED25519, ED25519-SK, ECDSA P-384/P-521, ML-DSA or RSA ≥ `MIN_RSA_BITS` key in `/home/pi/.ssh/authorized_keys`. They log the reason and print the steps for creating a key.
- **What counts as a login key:** forced-command keys (`command="..."`, such as the `ntp-ctl status` key for firewalla-nts-top's Hosts view), `cert-authority` lines and entries past their `expiry-time` don't count. Neither does anything while sshd ignores the file: `PubkeyAuthentication no`, an `AuthorizedKeysFile` that points elsewhere (also in a `Match User pi` block), or `StrictModes` with `~`, `~/.ssh` or `authorized_keys` writable by others. The check can't tell whether you hold the matching private key, so always test a new login.
- **Key types:** If any key in `/home/pi/.ssh/authorized_keys` or `/root/.ssh/authorized_keys` is ECDSA P-256, DSA or another non-policy type, `PubkeyAcceptedAlgorithms` is left out entirely.
- **RSA:** In `auto` mode, any RSA user key keeps RSA accepted. `no` is ignored unless `pi` has a key of another accepted type. `RequiredRSASize` is left out if any authorized RSA key, or the RSA host key, is under `MIN_RSA_BITS`.
- **Algorithm lists:** `PubkeyAcceptedAlgorithms` is left out if your `PREF_PUBKEY` would refuse every key `pi` can log in with.
- **Host keys:** `HostKeyAlgorithms` is left out (and logged at `err`) if sshd has no loadable host key that fits it, for example when a power loss emptied the ED25519 and RSA key files, or `PREF_HOSTKEY` lists only a type this box has no key for. `sshd -t` accepts such a config, but no client could connect.
- **Live re-check:** The watchdog watches `authorized_keys`. Adding a key relaxes the matching directive automatically.
- **Unsupported directives:** Each optional directive is tested with `sshd -t -o …` first and dropped if this sshd doesn't accept it.
- **Validation:** The new config is checked with `sshd -t` before the live files change, and again afterwards. If the second check fails, both files are restored from backup and sshd is not reloaded.

Run `ssh-hardening.sh preflight` to see each key's verdict (`OK` / `WEAK` / `BLOCK`), fingerprint and comment, with duplicates and CRLF line endings flagged. Use the fingerprint to find a key on your client (`ssh-keygen -lf ~/.ssh/id_ed25519.pub`) before you remove its line.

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
- **Auto-revert:** If `pi`'s last usable key disappears while passwords are off, the watchdog takes the password lines out of the drop-in and reloads sshd. The crypto policy stays. It logs this at `crit`. It first looks again for 3 seconds, so an editor that is just rewriting `authorized_keys` doesn't trigger it. Once a key comes back, `off` is re-applied. If sshd can't be reloaded, the log says that password login is still off, and every run tries again.
- If `passwords off` fails or is interrupted, the setting is not saved.
- **`Match` blocks:** a `Match` block elsewhere in the sshd config with `PasswordAuthentication yes` (or keyboard-interactive) wins over this script for the connections it matches. `passwords off` then refuses (exit 2) and names the line. If one is added later, `check` and `passwords status` report it.
- Run `passwords on` **before** requesting Firewalla Remote Support.
- Keep your current session open and test a new key login before you log out.

## CRLF line endings and backups

Keys pasted from Windows can leave `\r` at the end of `authorized_keys` lines. sshd still accepts them, but edits like `sed '/comment$/d'` silently miss those lines. `preflight` reports any file that contains them.

`fix-crlf` handles each `authorized_keys` file that has CRs:
1. It copies the file to `authorized_keys.bak-YYYYMMDD-HHMMSS-<ns>`, keeping owner and mode.
2. It strips the `\r` characters in place with an atomic rewrite.
3. It keeps only the newest **`BACKUP_KEEP`** (default **7**) `authorized_keys.bak-*` files, sorted by modification time. That includes backups you made by hand with the same prefix. The backup just made is always kept, even if the clock is behind.

To keep a different number of backups, set `BACKUP_KEEP=N` in `~/.firewalla/config/ssh-hardening.conf` (see [Changing settings](#changing-settings)).

The script makes no other persistent backups. The rollback copies of `sshd_config` are temporary and deleted on exit.

## Uninstall and restoring originals

```bash
./uninstall.sh              # remove hardening, then offer to restore authorized_keys
./uninstall.sh --yes        # restore without prompting
./uninstall.sh --keep-keys  # remove hardening, leave authorized_keys as it is now
```

The `post_main.d` script is renamed to `ssh-hardening.sh.disabled` first, so a reboot re-applies nothing even if a later step stops. Run `uninstall.sh` again to finish.

1. **sshd:** removes the drop-in and watchdog. It removes the `Include` line only if the script added it (tracked by the `/run` marker), then reloads sshd. Firewalla also resets `/etc` to stock at the next reboot anyway.
2. **authorized_keys:** restores `authorized_keys.orig-ssh-hardening`, the copy taken before this script changed anything.
   - It first prints how many lines were added since install (these will be dropped) and how many were removed (these will come back).
   - The current file is saved as a rotated `.bak-*` first, so keys added since install can be recovered.
   - Once restored, the `.orig` copy is deleted.
   - An original without any keys is never restored over a file that has some.
3. **Persistent state:** deletes the `passwords` and `nist` settings, the NIST mode host key and the `post_main.d` script, so nothing re-applies at boot. Your `ssh-hardening.conf`, `ssh-hardening-notify.conf` and the `.bak-*` backups are left in place. Delete them yourself if you don't need them.

**Installed before pristine copies existed?** The first run of the new version snapshots `authorized_keys` **as it is at that moment**. If you already have an earlier hand-made backup that is the real original, seed the snapshot with it **before** updating:
```bash
cp -p ~/.ssh/authorized_keys.bak-<date> ~/.ssh/authorized_keys.orig-ssh-hardening
```

## Watchdog

- `firewalla-ssh-hardening.path` fires when `sshd_config`, `sshd_config.d/`, either `authorized_keys` file or `ssh-hardening.conf` changes.
- `firewalla-ssh-hardening.timer` fires 5 minutes after boot, then hourly.
- Both run `enforce`. It is idempotent: sshd is reloaded only when something actually changed.
- **Survives Firewalla updates:** the units live in `/run` and the watchdog's copy in `/usr/local/sbin`, and both are recreated by `post_main.d` → `apply` on **every boot**.
- **Self-heal:** if the `/usr/local/sbin` copy disappears while the units are still running (e.g. the overlay is reset without a reboot), the service runs the persistent `post_main.d` copy's `apply` instead, which reinstalls the copy and the units. A warning is logged.
- **Boot without a key:** nothing is hardened, but the watchdog is installed and hardens as soon as `pi` has a login key.
- **Revival:** systemd stops a `.path` unit after more than 10 triggers in a minute. The next hourly run starts it again.
- **Health check:** `check` reports whether `.path` and `.timer` are active and whether the watchdog's copy matches the `post_main.d` copy. If not, it prints the fix and exits **6**.
- Changes to `ssh-hardening.conf` are applied by themselves. Run `check` afterwards to see if a value was refused.

## Alerts

The watchdog corrects things quietly, so without alerts you only find out from the log. Create `~/.firewalla/config/ssh-hardening-notify.conf` with an [ntfy](https://ntfy.sh/) topic, which works like a password:
```bash
echo 'NOTIFY_URL=https://ntfy.sh/your-topic' > ~/.firewalla/config/ssh-hardening-notify.conf
chmod 600 ~/.firewalla/config/ssh-hardening-notify.conf
~/.firewalla/config/post_main.d/ssh-hardening.sh test-alert
```
If you already have alerts in [firewalla-huge-blocklists](https://github.com/upmcplanetracker/firewalla-huge-blocklists), its `blocklists-notify.conf` is used and there is nothing to set up. `NOTIFY_KIND=webhook` sends JSON instead, and `NOTIFY_TOKEN` is sent as `Authorization: Bearer ...`. With several Firewallas, `NOTIFY_NAME=Office` puts a name in the title (up to 32 letters, digits, spaces and `. _ ' ( ) -`): `Firewalla (Office): ...`.

| Alert | Sent when | At most every |
|---|---|---|
| SSH settings corrected | Something changed `sshd_config` or the drop-in, and the watchdog put it right. Names the settings. You also get it after changing `ssh-hardening.conf`, or adding a key that changes the policy (such as a first RSA key) | hour |
| SSH password login is back on | The [safety valve](#password-login): passwords were off and `pi`'s last usable key is gone | hour |
| you may be locked out of SSH | The same, but sshd could not be reloaded | hour |
| NIST mode for SSH is paused | [NIST mode](#nist-mode) is on, but `pi`'s last key it accepts is gone | 20 hours |
| SSH hardening has a problem | The watchdog's run failed: no usable key, a refused setting, another config that wins, a full disk | 20 hours |

- Only the watchdog sends alerts, not the commands you run yourself and not the run at boot.
- The topic is never written to the log. Redirects are not followed.
- An alert that can't be sent is logged and changes nothing about the hardening.

## Interrupted runs

Every file is replaced by writing a complete temp file and renaming it, so a full disk, a kill or a power loss leaves the old or the new content, never half of it.

- **Killed between writing the config and reloading sshd:** the next run sees the `reload-pending` marker and reloads, and `check` fails until then. (`sshd -T` reads the files, not the running daemon, so it can't notice this.)
- **Signal (dropped SSH session, `systemctl stop`):** the config is rolled back.
- **Two runs at once:** they take turns. `remove` also stops a queued watchdog run, which would otherwise put everything back.

## Modes and exit codes

```
ssh-hardening.sh [apply|enforce|check|preflight|fix-crlf|restore-keys [--yes]|remove|passwords on|off|status [--yes]|nist check|on|off [--yes]|test-alert|-V|-h]
```
| Mode | Effect |
|---|---|
| `apply` (default) | `enforce` + install watchdog. Used by `post_main.d` |
| `enforce` | Fix drift → `sshd -t` → reload → verify. Used by the watchdog and after config changes |
| `check` | Read-only. Compares every policy line with `sshd -T`, reports how many config overrides are loaded, and reports watchdog health |
| `preflight` | Read-only. Lists key verdicts, duplicates and CRLF |
| `fix-crlf` | Strips Windows `\r` line endings from `authorized_keys` after making a rotated backup |
| `restore-keys [--yes]` | Puts back `authorized_keys.orig-ssh-hardening`. Shows lines added and removed, asks first, and saves the current file as a rotated backup |
| `passwords on\|off\|status [--yes]` | Toggle password login (see [Password login](#password-login)) |
| `nist check\|on\|off` | Compare with, or enforce, NIST's newest schedule (see [NIST mode](#nist-mode)) |
| `remove` | Removes the drop-in, the watchdog and (if the script added it) the Include line, then reloads sshd, for this boot only. `uninstall.sh` makes it permanent |
| `test-alert` | Sends a test [alert](#alerts) |
| `-V` | Prints the version. `check` shows it too |

| Exit | Meaning |
|---|---|
| 0 | OK |
| 1 | `sshd -t` failed, a file couldn't be written, or sshd couldn't be reloaded. Rolled back |
| 2 | Effective config ≠ policy (something earlier in the config, or a `Match` block, overrides it). `nist check`: deprecated algorithms are in use, or the rules are outdated |
| 3 | Usage or environment, or an invalid `ssh-hardening.conf` value (hardening applied, that key's default used) |
| 4 | Key gate: no policy-compatible key for `pi` (nothing applied), or none that NIST mode accepts |
| 5 | Aborted: `passwords off`, `nist on` or `restore-keys` not confirmed, or no terminal without `--yes` |
| 6 | `check`: policy is in effect, but the watchdog isn't running or its copy is outdated. Fix: `ssh-hardening.sh apply` |

The script re-runs itself with `sudo -n` when started as `pi`.

## Verify from a client

```bash
ssh -vv pi@<firewalla-ip> exit 2>&1 | grep -E 'kex: algorithm|host key algorithm|cipher:'
nmap --script ssh2-enum-algos -p22 <firewalla-ip>      # or: ssh-audit <firewalla-ip>
```
Expect `kex: algorithm: sntrup761x25519-sha512…` on today's Firewalla, or `mlkem768x25519-sha256` once it ships OpenSSH 9.9+.

## Troubleshooting

- Logs: `sudo journalctl -t firewalla-ssh-hardening -b --no-pager` (`pi` is not in `adm`/`systemd-journal`, so `sudo` is required; drop `-b` for history across boots)
- `requiredrsasize` missing from `check` → OpenSSH is older than 9.1 (Firewalla 8.9: expected), or a sub-`MIN_RSA_BITS` RSA key is present (run `preflight`).
- `pubkeyacceptedalgorithms` shows no `rsa-sha2-*` → this is expected in `auto` mode with no RSA user keys. Add an RSA key, or set `ALLOW_RSA_PUBKEYS=yes`.
- `pubkeyacceptedalgorithms` missing entirely → a non-policy key type (e.g. ECDSA P-256) is present (`preflight` shows `BLOCK`).
- `PerSource*` missing → this OpenSSH doesn't support it (upstream 9.8+, or a distro backport).
- `check` exits 3 right after you edit `ssh-hardening.conf` → a value is invalid. The error names the key.
- `check` exits 6 / prints `WATCHDOG:` lines → run `~/.firewalla/config/post_main.d/ssh-hardening.sh apply`. This is normal right after a manual `./ssh-hardening.sh apply` from the repo clone (the copies differ): use `./install.sh` instead.
- Watchdog state: `systemctl status firewalla-ssh-hardening.path firewalla-ssh-hardening.timer`

## Running the tests

`tests/run-tests.sh` runs the scripts against the real `sshd` of the machine in a private mount namespace: killed runs, full disks, broken config files, a wrong clock, unusable keys. It needs root and `openssh-server`. CI runs it on Ubuntu 22.04 (OpenSSH 8.9, as on Firewalla), 24.04, 26.04 and 26.10 (first with post-quantum keys). Don't run it on the Firewalla.
```bash
sudo tests/run-tests.sh
```
