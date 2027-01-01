#!/bin/bash
# tests/run-tests.sh — boundary tests for ssh-hardening.sh, install.sh and uninstall.sh.
#
# Runs the real scripts against the real sshd/ssh-keygen of this machine, in a
# private mount namespace: /etc/ssh, /home/pi, /root/.ssh, /run and
# /usr/local/sbin are throwaway tmpfs mounts, so nothing outside them changes.
# systemctl and logger are stubs (first in the script's PATH). sshd is never
# started; "reloaded" means the systemctl stub was asked to reload it.
#
# Usage: sudo tests/run-tests.sh            (not on the Firewalla itself)
#        sudo SCRIPT=/path/to/other/ssh-hardening.sh tests/run-tests.sh
# shellcheck disable=SC2317,SC2329   # tests are called through a variable
set -uo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
SCRIPT=${SCRIPT:-$REPO/ssh-hardening.sh}

if (( EUID != 0 )); then echo "Run as root (sudo $0)." >&2; exit 2; fi
if [[ -d /home/pi/.firewalla && -z ${IN_NS:-} ]]; then
    echo "This looks like a Firewalla; run the tests somewhere else." >&2; exit 2
fi
if [[ -z ${IN_NS:-} ]]; then
    mkdir -p /home/pi /root/.ssh
    exec env IN_NS=1 SCRIPT="$SCRIPT" unshare --mount --propagation private "$0" "$@"
fi

PASS=0 FAIL=0
ok()  { PASS=$((PASS + 1)); printf '  ok    %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf '  FAIL  %s\n' "$1"; [[ -z ${2:-} ]] || printf '%s\n' "$2" | sed 's/^/        /'; }
check()    { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n" "$(tail -n 4 "$OUT" 2>/dev/null)"; fi; }
check_not(){ local n=$1; shift; if "$@"; then bad "$n" "$(tail -n 4 "$OUT" 2>/dev/null)"; else ok "$n"; fi; }
check_eq() { if [[ $2 == "$3" ]]; then ok "$1"; else bad "$1" "expected: $2"$'\n'"actual:   $3"$'\n'"$(tail -n 4 "$OUT" 2>/dev/null)"; fi; }

# ─────────────────── fixture ───────────────────
CFG=/etc/ssh/sshd_config
DROPIN=/etc/ssh/sshd_config.d/00-firewalla-ssh-hardening.conf
CONFDIR=/home/pi/.firewalla/config
PMD=$CONFDIR/post_main.d/ssh-hardening.sh
AK=/home/pi/.ssh/authorized_keys
PW=$CONFDIR/ssh-hardening.passwords
CONF=$CONFDIR/ssh-hardening.conf
KEYS=$(mktemp -d)
OUT=$KEYS/out
CALLS=/run/systemctl.calls
for k in ed1 ed2 ed3; do ssh-keygen -q -t ed25519 -N '' -C "comment-$k" -f "$KEYS/$k"; done
ssh-keygen -q -t rsa -b 3072 -N '' -C rsa -f "$KEYS/rsa"
for k in 256 384; do ssh-keygen -q -t ecdsa -b $k -N '' -C "comment-p$k" -f "$KEYS/p$k"; done
ssh-keygen -q -t rsa -b 3072 -N '' -f "$KEYS/host_rsa"
ssh-keygen -q -t ed25519 -N '' -f "$KEYS/host_ed"
trap 'rm -rf "$KEYS"' EXIT
BASH_BIN=$(command -v bash)

# fresh — new tmpfs mounts and a stock box with one ED25519 key for pi.
fresh() {
    local m
    for m in /usr/local/sbin /etc/ssh /home/pi /root/.ssh /run; do umount "$m" 2>/dev/null; done
    mount -t tmpfs -o size=1m,mode=755 t /run
    mount -t tmpfs -o size=1m,mode=700 t /root/.ssh
    mount -t tmpfs -o size=1m,mode=755 t /home/pi
    mount -t tmpfs -o size=256k,mode=755 t /etc/ssh
    mount -t tmpfs -o size=1m,mode=755 t /usr/local/sbin
    mkdir -p /run/lock /run/sshd /etc/ssh/sshd_config.d "$CONFDIR/post_main.d"
    install -d -m 700 /home/pi/.ssh
    cp "$KEYS/host_rsa" /etc/ssh/ssh_host_rsa_key; cp "$KEYS/host_rsa.pub" /etc/ssh/ssh_host_rsa_key.pub
    cp "$KEYS/host_ed" /etc/ssh/ssh_host_ed25519_key; cp "$KEYS/host_ed.pub" /etc/ssh/ssh_host_ed25519_key.pub
    printf 'PermitRootLogin no\nX11Forwarding no\nSubsystem sftp internal-sftp\n' >"$CFG"
    install -m 600 "$KEYS/ed1.pub" "$AK"
    cat >/usr/local/sbin/systemctl <<EOF
#!$BASH_BIN
echo "\$*" >>$CALLS
case "\$*" in
  "reload ssh.service")
    [ ! -e /run/stub.kill-on-reload ] || { rm -f /run/stub.kill-on-reload; kill -9 \$PPID; sleep 1; exit 1; }
    [ ! -e /run/stub.term-on-reload ] || { rm -f /run/stub.term-on-reload; kill -TERM \$PPID; sleep 0.3; exit 0; }
    [ ! -e /run/stub.fail-reload ] || exit 1 ;;
  "is-active --quiet firewalla-ssh-hardening.path") [ ! -e /run/stub.path-dead ] || exit 3 ;;
  "start firewalla-ssh-hardening.path") rm -f /run/stub.path-dead ;;
esac
exit 0
EOF
    printf '#!%s\necho "$*" >>/run/syslog\n' "$BASH_BIN" >/usr/local/sbin/logger
    # Answers with /run/http-body and the HTTP code in /run/http-code (200 without it); /run/sent has what it was given.
    cat >/usr/local/sbin/curl <<EOF
#!$BASH_BIN
echo "\$*" >>/run/curl-args
cat >>/run/sent
flock -n /run/lock/firewalla-ssh-hardening.lock true || echo LOCKED >>/run/sent
cat /run/http-body 2>/dev/null
printf '\nhttp_code=%s\n' "\$(cat /run/http-code 2>/dev/null || echo 200)"
EOF
    chmod 755 /usr/local/sbin/{systemctl,logger,curl}
    install -m 755 "$SCRIPT" "$PMD"
    : >"$CALLS"; : >/run/syslog; : >"$OUT"
}
run()  { "$PMD" "$@" </dev/null >"$OUT" 2>&1; }     # the installed copy
rc_of(){ run "$@"; echo $?; }
reloads() { grep -c '^reload ssh.service$' "$CALLS"; }
eff()  { local e; e=$(sshd -T 2>/dev/null); grep -qix -- "$1" <<<"$e"; }  # effective sshd setting
has()  { grep -q -- "$1" "$2"; }
fill() { dd if=/dev/zero of="$1/.filler" bs=4096 >/dev/null 2>&1; }  # leaves no free page

# ─────────────────── tests ───────────────────
t_baseline() {
    fresh
    check_eq "apply succeeds" 0 "$(rc_of apply)"
    check "drop-in is effective" eff "maxstartups 10:30:60"
    check_eq "sshd reloaded once" 1 "$(reloads)"
    check_eq "check passes" 0 "$(rc_of check)"
    run enforce
    check_eq "second run changes nothing" 1 "$(reloads)"
    check "stock settings kept" eff "permitrootlogin no"
}

t_lost_reload() {
    fresh
    : >/run/stub.kill-on-reload
    run apply
    check "interrupted run left the drop-in in place" [ -f "$DROPIN" ]
    : >"$CALLS"
    run enforce
    check_eq "next run reloads sshd although the files already match" 1 "$(reloads)"
    : >"$CALLS"
    run enforce
    check_eq "and only once" 0 "$(reloads)"
    fresh
    : >/run/stub.kill-on-reload
    run apply
    check_not "check does not report PASS while the reload is outstanding" run check
}

t_signal_rollback() {
    fresh
    : >/run/stub.term-on-reload
    run apply
    check_not "terminated run rolls the drop-in back" [ -e "$DROPIN" ]
    check_not "terminated run rolls sshd_config back" has '^Include' "$CFG"
    fresh
    : >/run/stub.fail-reload
    check_eq "failed reload is an error" 1 "$(rc_of apply)"
    rm -f /run/stub.fail-reload
    check_eq "and the next run recovers" 0 "$(rc_of apply)"
}

t_disk_full() {
    fresh
    run apply
    printf 'PermitRootLogin no\nX11Forwarding no\nSubsystem sftp internal-sftp\n' >"$CFG"   # rewritten by firmware
    cp "$CFG" "$KEYS/cfg"
    fill /etc/ssh
    check_not "no space: enforce fails" run enforce
    check "no space: sshd_config is untouched" cmp -s "$CFG" "$KEYS/cfg"
    rm -f /etc/ssh/.filler
    check_eq "recovers once there is space" 0 "$(rc_of enforce)"
    check "stock settings survive" eff "permitrootlogin no"

    fresh
    run apply
    : >"$CFG"
    check_not "empty sshd_config (writer mid-way) is not adopted" run enforce
    check_eq "and is left alone" 0 "$(stat -c %s "$CFG")"
}

t_bad_conf() {
    fresh
    printf 'BACKUP_KEEP=banana\nMIN_RSA_BITS=4096\n' >"$CONF"
    check_eq "bad value: exit 3" 3 "$(rc_of apply)"
    check "bad value: hardening is applied anyway" eff "maxstartups 10:30:60"
    check "bad value: watchdog installed" [ -f /run/systemd/system/firewalla-ssh-hardening.path ]
    check "bad value is named" has BACKUP_KEEP "$OUT"
    check_eq "check reports it" 3 "$(rc_of check)"
    check_eq "remove works with a broken conf" 0 "$(rc_of remove)"
    check_not "and removes the drop-in" [ -e "$DROPIN" ]

    fresh
    echo 'PREF_KEX="not-a-kex"' >"$CONF"
    run apply
    check "unsupported list: built-in list used" has '^KexAlgorithms .*curve25519-sha256' "$DROPIN"

    fresh
    echo 'MIN_RSA_BITS=08192' >"$CONF"
    install -m 600 "$KEYS/rsa.pub" "$AK"
    run apply
    check "leading zero is rejected, not an arithmetic error" has '^MaxStartups' "$DROPIN"
    check_not "no arithmetic error" has 'value too great' "$OUT"

    fresh
    run apply; run passwords off --yes
    echo 'BACKUP_KEEP=0' >"$CONF"
    run passwords on
    check "passwords on works with a broken conf" eff "passwordauthentication yes"
}

t_key_gate() {
    fresh
    run apply; run passwords off --yes
    check "passwords off is effective" eff "passwordauthentication no"
    : >"$AK"
    check_eq "last key gone: exit 4" 4 "$(rc_of enforce)"
    check "last key gone: password login is back" eff "passwordauthentication yes"
    check "last key gone: crypto policy stays" eff "maxstartups 10:30:60"
    check "last key gone: sshd reloaded" [ "$(reloads)" -ge 3 ]
    install -m 600 "$KEYS/ed1.pub" "$AK"
    run enforce
    check "key back: passwords off again" eff "passwordauthentication no"

    # authorized_keys truncated and rewritten by an editor or a sync job
    : >"$AK"
    ( sleep 1; cat "$KEYS/ed1.pub" >"$AK" ) &
    check_eq "file caught mid-rewrite: no false alarm" 0 "$(rc_of enforce)"
    check "file caught mid-rewrite: passwords stay off" eff "passwordauthentication no"
    wait
}

t_valve_retry() {
    fresh; run apply; run passwords off --yes
    : >"$AK"
    : >/run/stub.fail-reload
    run enforce
    check_not "reload failed: no claim that password login is back" has 'password login restored' /run/syslog
    rm -f /run/stub.fail-reload; : >"$CALLS"
    check_eq "next run without a key: exit 4" 4 "$(rc_of enforce)"
    check_eq "and it reloads sshd, so password login really is back" 1 "$(reloads)"
    : >"$CALLS"; run enforce
    check_eq "and only once" 0 "$(reloads)"

    fresh; run apply; run passwords off --yes
    : >"$AK"
    : >/run/stub.kill-on-reload
    run enforce
    : >"$CALLS"; run enforce
    check_eq "killed before the reload: next run reloads" 1 "$(reloads)"
}

t_host_keys() {
    fresh; run apply
    check "good host keys: HostKeyAlgorithms is set" has '^HostKeyAlgorithms ' "$DROPIN"

    # Only the ECDSA key survived: ED25519 and RSA files cut short by a power loss.
    fresh
    ssh-keygen -q -t ecdsa -N '' -f /etc/ssh/ssh_host_ecdsa_key
    : >/etc/ssh/ssh_host_ed25519_key; : >/etc/ssh/ssh_host_rsa_key
    run apply
    check_not "no loadable host key fits: HostKeyAlgorithms is left out" has '^HostKeyAlgorithms' "$DROPIN"
    check "the rest of the policy is applied" has '^KexAlgorithms' "$DROPIN"
    check "and it is reported" has 'host keys fits' /run/syslog
    ssh-keygen -q -t ed25519 -N '' -f "$KEYS/new"; cat "$KEYS/new" >/etc/ssh/ssh_host_ed25519_key; rm -f "$KEYS/new"*
    run enforce
    check "key repaired: HostKeyAlgorithms is back" has '^HostKeyAlgorithms' "$DROPIN"

    fresh
    rm -f /etc/ssh/ssh_host_ed25519_key*
    echo 'PREF_HOSTKEY="ssh-ed25519"' >"$CONF"
    run apply
    check_not "conf list without a matching host key is not written" has '^HostKeyAlgorithms' "$DROPIN"
}

t_unusable_keys() {
    local k; k=$(cat "$KEYS/ed1.pub")
    local -A line=(
        [forced-command]="restrict,command=\"ntp-ctl status\" $k"
        [expired]="expiry-time=\"20200101\" $k"
        [certificate-authority]="cert-authority $k"
    )
    local n
    for n in "${!line[@]}"; do
        fresh; run apply
        printf '%s\n' "${line[$n]}" >"$AK"
        check_eq "$n key does not count as a login key" 4 "$(rc_of passwords off --yes)"
        check "$n key: password login stays on" eff "passwordauthentication yes"
    done
    fresh; run apply
    printf 'from="192.168.1.0/24",expiry-time="20990101" %s\n' "$k" >"$AK"
    check_eq "from= and a future expiry-time count" 0 "$(rc_of passwords off --yes)"
    fresh; run apply
    chmod 666 "$AK"
    check_eq "world-writable authorized_keys (StrictModes) does not count" 4 "$(rc_of passwords off --yes)"

    fresh
    echo 'PREF_PUBKEY="rsa-sha2-512"' >"$CONF"
    echo 'ALLOW_RSA_PUBKEYS=yes' >>"$CONF"
    run apply
    check_not "algorithm list that would refuse pi's only key is not written" has '^PubkeyAccepted' "$DROPIN"
}

# Settings elsewhere in sshd_config that decide who can log in.
t_other_config() {
    local n
    local -A off=(
        [PubkeyAuthentication]='PubkeyAuthentication no'
        [PubkeyAuthentication-for-pi]=$'Match User pi\n  PubkeyAuthentication no'
        [AuthorizedKeysFile]='AuthorizedKeysFile /etc/ssh/keys/%u'
        [AuthorizedKeysFile-none]='AuthorizedKeysFile none'
    )
    for n in "${!off[@]}"; do
        fresh; printf '%s\n' "${off[$n]}" >>"$CFG"
        check_eq "$n: keys can't log in, so passwords stay on" 4 "$(rc_of passwords off --yes)"
        check "$n: effective" eff "passwordauthentication yes"
    done
    for n in .ssh/authorized_keys %h/.ssh/authorized_keys '/home/%u/.ssh/authorized_keys /etc/x'; do
        fresh; echo "AuthorizedKeysFile $n" >>"$CFG"
        check_eq "AuthorizedKeysFile $n is pi's file" 0 "$(rc_of passwords off --yes)"
    done
    fresh; run apply; run passwords off --yes; echo 'PubkeyAuthentication no' >>"$CFG"; run enforce
    check "keys turned off later: password login comes back" eff "passwordauthentication yes"

    fresh; printf 'Match Address 192.168.0.0/16\n  X11Forwarding no\n  passwordauthentication=yes\n' >>"$CFG"
    check_eq "Match block that turns passwords on: off is refused" 2 "$(rc_of passwords off --yes)"
    check "and names the line" has "sshd_config:[0-9]" "$OUT"
    check_not "and is not remembered" [ -e "$PW" ]
    check_eq "with passwords on it is no problem" 0 "$(rc_of enforce)"
    fresh; run apply; run passwords off --yes
    printf 'Match User x\n  KbdInteractiveAuthentication yes\n' >/etc/ssh/sshd_config.d/50-other.conf
    check_eq "added later: check fails" 2 "$(rc_of check)"
    run passwords status
    check "and status says so" has "50-other.conf:2" "$OUT"
    fresh; printf 'Match User x\n  PasswordAuthentication no\n' >>"$CFG"
    check_eq "Match block that turns passwords off is fine" 0 "$(rc_of passwords off --yes)"
}

# ML-DSA + ED25519 keys, OpenSSH 10.4 and later.
t_pq_keys() {
    if ! grep -qx ssh-mldsa44-ed25519 < <(ssh -Q key-sig); then echo "  (not in this OpenSSH)"; return; fi
    [[ -f $KEYS/pq ]] || ssh-keygen -q -t mldsa44-ed25519 -N '' -C comment-pq -f "$KEYS/pq"
    fresh; install -m 600 "$KEYS/pq.pub" "$AK"
    check_eq "a post-quantum key alone passes the key gate" 0 "$(rc_of apply)"
    check "and stays accepted" has '^PubkeyAcceptedAlgorithms .*ssh-mldsa44-ed25519' "$DROPIN"
    run preflight
    check "preflight says OK" grep -qE '^OK +MLDSA44-ED25519-' "$OUT"
    run passwords off --yes; run enforce
    check "the safety valve does not take it for a missing key" eff "passwordauthentication no"
    echo 'ALLOW_RSA_PUBKEYS=no' >"$CONF"; run enforce
    check_not "ALLOW_RSA_PUBKEYS=no is honoured" has '^PubkeyAcceptedAlgorithms .*rsa' "$DROPIN"

    fresh; cat "$KEYS/pq.pub" >>"$AK"
    echo 'PREF_PUBKEY="ssh-ed25519"' >"$CONF"; run apply
    check_not "not in the user's own list: no restriction that would lock it out" has '^PubkeyAccepted' "$DROPIN"

    fresh; ssh-keygen -q -t mldsa44-ed25519 -N '' -f /etc/ssh/ssh_host_mldsa44_ed25519_key; run apply
    check "a post-quantum host key is offered" has '^HostKeyAlgorithms .*ssh-mldsa44-ed25519' "$DROPIN"
}

t_passwords_state() {
    fresh; run apply
    : >/run/stub.fail-reload
    check_not "passwords off with a failing reload is an error" run passwords off --yes
    check_not "and the setting is not remembered" [ -e "$PW" ]
    fresh; run apply; run passwords off --yes
    : >/run/stub.fail-reload
    run passwords off --yes; echo '# x' >>"$DROPIN"; run passwords off --yes
    check "an earlier successful 'off' is kept" [ -e "$PW" ]
}

t_snapshot() {
    fresh
    cat "$KEYS"/ed[123].pub >"$AK"
    # Interrupted copy: the space runs out half way.
    head -c 20000 /dev/zero | tr '\0' '#' >"$KEYS/big"; { cat "$KEYS/big"; echo; cat "$KEYS/ed1.pub"; } >"$AK"
    fill /home/pi
    run apply
    rm -f /home/pi/.filler
    check_not "failed snapshot leaves no truncated pristine copy" [ -e "$AK.orig-ssh-hardening" ]
    run apply
    check "next run takes the full copy" cmp -s "$AK" "$AK.orig-ssh-hardening"

    fresh
    : >"$AK"; run apply                           # first boot, no key yet
    cat "$KEYS/ed1.pub" >"$AK"; run apply
    run restore-keys --yes
    check "restore never swaps working keys for a file without keys" has comment-ed1 "$AK"
    fresh
    : >"$AK.orig-ssh-hardening"                   # empty copy taken by an older version
    run restore-keys --yes
    check "same for an empty copy from an older version" has comment-ed1 "$AK"
}

t_backups() {
    local i
    fresh
    for i in 1 2 3 4 5 6 7; do echo "b$i" >"$AK.bak-2099010$i"; touch -d "2099-01-0$i" "$AK.bak-2099010$i"; done
    sed 's/$/\r/' "$KEYS/ed1.pub" >"$AK"; cp "$AK" "$KEYS/crlf"
    run fix-crlf                                   # clock is behind every existing backup
    check_not "CRs stripped" has $'\r' "$AK"
    local found=no f
    for f in "$AK".bak-*; do cmp -s "$f" "$KEYS/crlf" && found=yes; done
    check_eq "the backup just made survives rotation when the clock is behind" yes "$found"
    check_eq "rotation still caps the count" 7 "$(find /home/pi/.ssh -name 'authorized_keys.bak-*' | wc -l)"
}

t_watchdog() {
    fresh; run apply
    : >/run/stub.path-dead                         # systemd gave up on the path unit (start limit)
    run enforce
    check_not "hourly run restarts a dead path unit" [ -e /run/stub.path-dead ]

    fresh
    : >"$AK"
    check_eq "boot without a key: exit 4" 4 "$(rc_of apply)"
    check "boot without a key: watchdog waits for one" [ -f /run/systemd/system/firewalla-ssh-hardening.path ]
    check_not "boot without a key: sshd untouched" [ -e "$DROPIN" ]
    cat "$KEYS/ed1.pub" >"$AK"
    /usr/local/sbin/firewalla-ssh-hardening enforce >"$OUT" 2>&1
    check "key added later: the watchdog's run hardens" eff "maxstartups 10:30:60"

    fresh; run apply; : >"$CALLS"; run remove
    check "remove also stops a queued watchdog run" grep -q '^stop .*hardening.service' "$CALLS"
}

t_alerts() {
    local url='url = "https://ntfy.example/secret-topic"'
    watchdog() { SSH_HARDENING_WATCHDOG=1 run enforce; }
    alerts() { grep -c '^url' /run/sent 2>/dev/null; }
    fresh
    run apply
    check "units start it as the watchdog" has '^Environment=SSH_HARDENING_WATCHDOG=1' /run/systemd/system/firewalla-ssh-hardening.service
    check "settings file is watched" has "^PathChanged=$CONF\$" /run/systemd/system/firewalla-ssh-hardening.path
    rm "$DROPIN"
    watchdog
    check "no settings: drift is corrected" [ -f "$DROPIN" ]
    check_not "no settings: nothing sent" [ -e /run/sent ]
    check_not "no settings: no complaint" has 'no alert sent' /run/syslog

    printf '# mine\nNOTIFY_URL = "https://ntfy.example/secret-topic"\nNOTIFY_COOLDOWN_HOURS=20\n' >"$CONFDIR/blocklists-notify.conf"
    watchdog
    check_not "nothing changed: no alert" [ -e /run/sent ]
    rm "$DROPIN"
    run enforce
    check_not "a run of yours sends none" [ -e /run/sent ]
    sed -i 's/^Ciphers .*/Ciphers aes128-cbc/; /^MACs/d; $ a X11Forwarding yes' "$DROPIN"
    watchdog
    check "drift is corrected" has '^Ciphers chacha20' "$DROPIN"
    check_eq "one alert" 1 "$(alerts)"
    check "to the server in huge-blocklists' settings" has "$url" /run/sent
    check "names what was changed" has "Changed in $DROPIN: Ciphers, MACs, X11Forwarding" /run/sent
    check_not "sent after the lock was released" has LOCKED /run/sent
    check_not "topic not in the log" has secret-topic /run/syslog
    check_not "nor on the command line" has secret-topic /run/curl-args
    rm "$DROPIN"; watchdog
    check_eq "not again within the hour" 1 "$(alerts)"
    touch -d '2 hours ago' /run/firewalla-ssh-hardening.alerted-drift
    sed -i 1d "$CFG"; watchdog
    check_eq "but after it" 2 "$(alerts)"
    check "sshd_config overwritten: said so" has "$CFG was changed" /run/sent

    # The safety valve.
    fresh
    echo 'NOTIFY_URL=https://ntfy.example/secret-topic' >"$CONFDIR/ssh-hardening-notify.conf"
    run apply; run passwords off --yes
    : >"$AK"; watchdog
    check "passwords are back on" eff "passwordauthentication yes"
    check_eq "one alert, not a second one for the failed run" 1 "$(alerts)"
    check "which says so" has 'Title: Firewalla: SSH password login is back on' /run/sent
    watchdog
    check_eq "a missing key after that: reported once more" 2 "$(alerts)"
    check "as a problem" has 'SSH hardening has a problem' /run/sent
    watchdog
    check_eq "and not every hour" 2 "$(alerts)"
    install -m 600 "$KEYS/ed1.pub" "$AK"; watchdog
    check_not "forgotten when all is well" [ -e /run/firewalla-ssh-hardening.alerted-failed ]

    # Sending fails.
    fresh
    echo 'NOTIFY_URL=https://ntfy.example/secret-topic' >"$CONFDIR/ssh-hardening-notify.conf"
    run apply; rm "$DROPIN"; echo 403 >/run/http-code
    check_eq "a refused alert doesn't fail the run" 0 "$(SSH_HARDENING_WATCHDOG=1 rc_of enforce)"
    check "but is logged" has 'could not send an alert to https://ntfy.example: HTTP 403' /run/syslog
    rm /run/http-code "$DROPIN"; watchdog
    check_eq "and the next one goes out" 2 "$(alerts)"
    : >/run/stub.term-on-reload; rm "$DROPIN" /run/firewalla-ssh-hardening.alerted-drift; watchdog
    check_eq "a run that is stopped (remove) sends none" 2 "$(alerts)"

    check_eq "test-alert" 0 "$(rc_of test-alert)"
    check "is sent" has 'test from ssh-hardening.sh' /run/sent
    # shellcheck disable=SC2016  # the point is that it is not expanded
    echo 'NOTIFY_URL=$(touch /run/evil)' >"$CONFDIR/ssh-hardening-notify.conf"
    check_eq "test-alert with a bad address" 3 "$(rc_of test-alert)"
    check_not "which is never executed" [ -e /run/evil ]
    printf 'NOTIFY_URL=https://hook.example/x\nNOTIFY_KIND=webhook\nNOTIFY_TOKEN=abc.def\n' >"$CONFDIR/ssh-hardening-notify.conf"
    run test-alert
    check "webhook JSON" has '"{\\"key\\":\\"ssh_test\\",\\"title\\":' /run/sent
    check "token" has 'Authorization: Bearer abc.def' /run/sent
    check_not "no name set: none sent" has '"firewalla' /run/sent
    echo 'NOTIFY_NAME="Mom'"'"'s (attic)"' >>"$CONFDIR/ssh-hardening-notify.conf"
    run test-alert
    check "the name is in the title" has "Firewalla (Mom's (attic)): test from" /run/sent
    check "and in the JSON" has '"firewalla\\":\\"Mom' /run/sent
    printf 'NOTIFY_URL=https://ntfy.example/t\nNOTIFY_NAME=a"b\n' >"$CONFDIR/ssh-hardening-notify.conf"
    rm /run/sent
    check_eq "a bad name doesn't stop the alert" 0 "$(rc_of test-alert)"
    check "it is left out" has 'Title: Firewalla: test from' /run/sent
    check "and the log says so" has 'NOTIFY_NAME can have' /run/syslog
}

# NIST mode: no ED25519, P-256 or plain X25519.
NIST=$CONFDIR/ssh-hardening.nist
HK=$CONFDIR/ssh-hardening_host_ecdsa384_key
t_nist_keys() {
    fresh; install -m 600 "$KEYS/p384.pub" "$AK"
    check_eq "P-384 key alone passes the key gate" 0 "$(rc_of apply)"
    check "and is accepted next to ED25519" has '^PubkeyAcceptedAlgorithms ssh-ed25519,.*ecdsa-sha2-nistp384' "$DROPIN"
    check_not "NIST mode is off by default: no HostKey" has '^HostKey ' "$DROPIN"
    fresh; install -m 600 "$KEYS/p256.pub" "$AK"
    check_eq "P-256 key alone does not" 4 "$(rc_of apply)"
}

t_nist_mode() {
    fresh; run apply; cp "$DROPIN" "$KEYS/normal"
    check_eq "only an ED25519 key: refused" 4 "$(rc_of nist on --yes)"
    check_not "and not remembered" [ -e "$NIST" ]
    check "nothing changed" cmp -s "$DROPIN" "$KEYS/normal"
    install -m 600 "$KEYS/p256.pub" "$AK"; cat "$KEYS/ed1.pub" >>"$AK"
    check_eq "P-256 doesn't count either" 4 "$(rc_of nist on --yes)"

    cat "$KEYS/p384.pub" >>"$AK"; run enforce
    check_eq "no terminal, no --yes: refused" 5 "$(rc_of nist on)"
    check_not "nothing remembered" [ -e "$NIST" ]
    check_eq "with a P-384 key: on" 0 "$(rc_of nist on --yes)"
    check "names the keys that stop working" has 'comment-ed1' "$OUT"
    check_not "but not the one that works" grep -q 'comment-p384' "$OUT"
    check "warns if the box is old" [ -n "$(grep 'has old software' "$OUT" || ssh -Q key-sig | grep mldsa)" ]
    check "says that clients will refuse the new host key" has 'ssh-keygen -R' "$OUT"
    local k
    for k in kexalgorithms hostkeyalgorithms pubkeyacceptedalgorithms; do
        check_not "$k: nothing deprecated" grep -qE ' (.*,)?(curve25519|ssh-ed25519|sk-ssh-ed25519|[a-z0-9-]*nistp256)' <(sshd -T | grep -i "^$k ")
        check "$k: has P-384" grep -q nistp384 <(sshd -T | grep -i "^$k ")
    done
    check "post-quantum key exchange stays first" grep -qiE '^kexalgorithms (mlkem|sntrup)' <(sshd -T)
    check "the new host key is used" eff "hostkey $HK"
    check "and private" [ "$(stat -c '%a %u' "$HK")" = "600 0" ]
    check_eq "check passes" 0 "$(rc_of check)"
    check "and says so" has '^NIST mode: on' "$OUT"
    run preflight
    check "preflight: old key is refused" grep -qE '^BLOCK +ED25519-' "$OUT"
    check "preflight: new key is OK" grep -qE '^OK +ECDSA-384' "$OUT"

    # As after a reboot: /etc and /run are stock again.
    cp "$HK" "$KEYS/hk"
    rm -f "$DROPIN" /run/firewalla-ssh-hardening.*; sed -i 1d "$CFG"
    check_eq "reboot: applied again" 0 "$(rc_of apply)"
    check "still NIST mode" has '^KexAlgorithms .*nistp384' "$DROPIN"
    check "with the same host key" cmp -s "$HK" "$KEYS/hk"
    : >"$CALLS"; run enforce
    check_eq "stable: no reload without a change" 0 "$(reloads)"
    echo 'PREF_KEX="curve25519-sha256"' >"$CONF"; run enforce
    check_not "ssh-hardening.conf can't bring old ones back" has curve25519-sha256 <(sed 's/sntrup761x25519[^,]*//g' "$DROPIN")
    rm "$CONF"

    # Cut short by a power loss.
    : >"$HK"; run apply
    check "damaged host key is replaced" ssh-keygen -y -P '' -f "$HK"
    check_eq "and check passes" 0 "$(rc_of check)"

    check_eq "off" 0 "$(rc_of nist off)"
    run enforce
    check "back to the normal policy" cmp -s <(grep -v '^Pubkey' "$DROPIN") <(grep -v '^Pubkey' "$KEYS/normal")
    check_not "not remembered" [ -e "$NIST" ]
}

t_nist_lockout() {
    fresh; echo 'NOTIFY_URL=https://ntfy.example/t' >"$CONFDIR/ssh-hardening-notify.conf"
    cat "$KEYS/p384.pub" >>"$AK"; run apply; run nist on --yes; run passwords off --yes
    install -m 600 "$KEYS/ed1.pub" "$AK"
    SSH_HARDENING_WATCHDOG=1 run enforce
    check "last new key gone: ED25519 works again" has '^PubkeyAcceptedAlgorithms ssh-ed25519' "$DROPIN"
    check "passwords stay off, since a key works" eff "passwordauthentication no"
    check "there is an alert" has 'NIST mode for SSH is paused' /run/sent
    run check
    check "check says it is paused" has PAUSED "$OUT"
    cat "$KEYS/p384.pub" >>"$AK"; run enforce
    check_not "new key back: ED25519 off again" has 'ssh-ed25519,\|ssh-ed25519$' "$DROPIN"
    : >"$AK"
    check_eq "no key at all: exit 4" 4 "$(rc_of enforce)"
    check "and password login is back" eff "passwordauthentication yes"

    fresh; cat "$KEYS/p384.pub" >>"$AK"; run apply
    : >/run/stub.fail-reload
    check_not "failing reload: 'on' is an error" run nist on --yes
    check_not "and not remembered" [ -e "$NIST" ]
    rm /run/stub.fail-reload; run enforce
    check "ED25519 still works" has '^PubkeyAcceptedAlgorithms ssh-ed25519' "$DROPIN"

    fresh; cat "$KEYS/p384.pub" >>"$AK"; run apply; echo '# older' >>/usr/local/sbin/firewalla-ssh-hardening
    check_eq "outdated watchdog copy would undo it: refused" 3 "$(rc_of nist on --yes)"

    fresh; cat "$KEYS/rsa.pub" >>"$AK"; run apply
    check_eq "an RSA-3072 key is enough" 0 "$(rc_of nist on --yes)"
    check "and is accepted" has '^PubkeyAcceptedAlgorithms .*rsa-sha2-512' "$DROPIN"
}

t_nist_check() {
    fresh; run apply; cp "$DROPIN" "$KEYS/before"
    check_eq "normal policy: exit 2" 2 "$(rc_of nist check)"
    check "names the old login key" grep -qE '^OLD +Your key +ED25519-256' "$OUT"
    check "and the old key exchange" grep -qE '^OLD +Key exchange .*curve25519-sha256' "$OUT"
    check "no answer from GitHub: said so" has 'Could not ask GitHub' "$OUT"
    check "read-only" cmp -s "$DROPIN" "$KEYS/before"
    cat "$KEYS/p384.pub" >>"$AK"; run nist on --yes
    check_eq "NIST mode: exit 0" 0 "$(rc_of nist check)"
    check "old key is refused, not a problem" grep -qE '^REFUSED +Your key +ED25519' "$OUT"
    printf 'readonly NIST_DATE=2099-01-01\ntouch /run/evil\n' >/run/http-body
    check_eq "newer rules on GitHub: exit 2" 2 "$(rc_of nist check)"
    check "says so" has 'OUTDATED.*2099-01-01' "$OUT"
    check_not "what GitHub sends is never executed" [ -e /run/evil ]
    check_eq "--offline doesn't ask" 0 "$(rc_of nist check --offline)"
    grep '^readonly NIST_DATE=' "$SCRIPT" >/run/http-body
    check_eq "same rules: exit 0" 0 "$(rc_of nist check)"
    check "says so" has 'the newest this project has' "$OUT"
    check_eq "unknown argument" 3 "$(rc_of nist maybe)"
    check_eq "misspelled confirmation" 3 "$(rc_of nist on --yess)"
}

t_privsep_dir() {
    fresh; rm -rf /run/sshd
    check_eq "works before ssh.service created /run/sshd" 0 "$(rc_of apply)"
}

t_installers() {
    fresh; rm -f "$PMD"
    local d=/run/clone; mkdir -p $d; cp "$REPO"/{install,uninstall}.sh $d/; cp "$SCRIPT" $d/ssh-hardening.sh; chmod 755 $d/*.sh
    chmod 644 $d/ssh-hardening.sh
    bash $d/install.sh </dev/null >"$OUT" 2>&1
    check_eq "install.sh succeeds from a download without the x bit" 0 $?
    check "hook is executable" [ -x "$PMD" ]
    check_eq "no temp files in post_main.d" ssh-hardening.sh "$(ls -A "$CONFDIR/post_main.d")"

    # A copy cut short must not replace the hook that works.
    cp "$PMD" "$KEYS/good"
    { cat "$SCRIPT"; head -c 200000 /dev/zero | tr '\0' '#'; } >$d/ssh-hardening.sh
    fill /home/pi
    bash $d/install.sh </dev/null >"$OUT" 2>&1
    rm -f /home/pi/.filler
    check "interrupted update keeps the previous hook" cmp -s "$PMD" "$KEYS/good"

    cat "$KEYS/ed2.pub" >>"$AK"; : >"$NIST"; : >"$HK"
    bash $d/uninstall.sh </dev/null >"$OUT" 2>&1   # no terminal, no --yes: stops at the key question
    check_not "uninstall cut short: nothing left for the next boot to run" [ -e "$PMD" ]
    bash $d/uninstall.sh --yes </dev/null >"$OUT" 2>&1
    check_eq "uninstall can be repeated and finishes" 0 $?
    check_eq "NIST state and host key are gone" "" "$(ls "$NIST" "$HK" 2>/dev/null)"
    check_not "original keys restored" has comment-ed2 "$AK"
    check_eq "post_main.d is empty" "" "$(ls -A "$CONFDIR/post_main.d")"
}

for t in ${TESTS:-t_baseline t_lost_reload t_signal_rollback t_disk_full t_bad_conf t_key_gate t_valve_retry t_host_keys t_unusable_keys t_other_config t_pq_keys \
         t_passwords_state t_snapshot t_backups t_watchdog t_alerts t_nist_keys t_nist_mode t_nist_lockout t_nist_check t_privsep_dir t_installers}; do
    echo "${t#t_}"
    "$t"
done
echo
echo "$(ssh -V 2>&1 | cut -d, -f1): $PASS passed, $FAIL failed"
(( FAIL == 0 ))
