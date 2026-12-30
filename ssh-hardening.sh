#!/bin/bash
# ssh-hardening.sh — enforce modern-only SSH crypto on Firewalla.
#
# Install: /home/pi/.firewalla/config/post_main.d/ssh-hardening.sh  (chmod 755)
#
# Firewalla's root FS is an overlay that resets on reboot/firmware update, so
# this runs every boot from post_main.d. It then installs *runtime* systemd
# units (/run, no persistent footprint) that re-enforce whenever sshd_config,
# the drop-in dir, authorized_keys or ssh-hardening.conf change, plus hourly.
#
# Usage: ssh-hardening.sh [apply|enforce|check|preflight|fix-crlf|restore-keys [--yes]|remove|passwords on|off|status [--yes]|test-alert|-V|-h]
#   apply      (default) enforce + install watchdog units     <- post_main.d
#   enforce    fix drift, validate, reload, verify            <- watchdog
#   check      read-only; exit 0 iff effective config matches policy
#   preflight  read-only; exit 0 iff pi has >=1 key the policy accepts and that can
#              open a normal login (not forced-command, expired or cert-authority)
#   fix-crlf   strip Windows CR line endings from authorized_keys (backup first,
#              newest BACKUP_KEEP backups kept)
#   restore-keys  put back authorized_keys.orig-ssh-hardening (pristine copy taken on
#              first run); current file is backed up first. Used by uninstall.sh
#   remove     delete drop-in + watchdog (+ Include line if we added it), reload sshd
#   passwords  on|off|status: toggle password SSH login (persists across reboot).
#              'off' needs a pi key + typed confirmation (or --yes). Auto-reverts
#              to 'on' if pi's last usable key disappears.
#   test-alert send a test alert (settings: ssh-hardening-notify.conf, see CONFIGURATION.md)
#   -V         print the version of this script
#
# Exit: 0 ok | 1 sshd -t failed (rolled back) | 2 effective config != policy
#       3 usage/env, or a bad ssh-hardening.conf value (hardening applied with that key's default)
#       4 key gate: no policy-compatible key for pi | 5 aborted by user
#       6 check: policy OK but watchdog not running / outdated (fix: apply)

set -Eeuo pipefail
umask 022
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

readonly NAME=firewalla-ssh-hardening
readonly VERSION=1.2.0                          # same as the release tag
readonly SSHD_CONFIG=/etc/ssh/sshd_config
readonly DROPIN_DIR=/etc/ssh/sshd_config.d
readonly DROPIN=$DROPIN_DIR/00-$NAME.conf       # 00- so no other drop-in sorts ahead (first match wins)
readonly INCLUDE_LINE='Include /etc/ssh/sshd_config.d/*.conf'
readonly BIN=/usr/local/sbin/$NAME              # root-owned copy executed by the units
readonly PMD=/home/pi/.firewalla/config/post_main.d/ssh-hardening.sh   # persistent copy run at boot
readonly UNIT_DIR=/run/systemd/system
readonly LOCK=/run/lock/$NAME.lock
readonly RELOAD_PENDING=/run/$NAME.reload-pending   # config written but sshd not reloaded on it yet
readonly PRIVSEP_DIR=/run/sshd             # sshd -t/-T fail without it (absent while ssh is socket-activated)
readonly INCLUDE_MARKER=/run/$NAME.include-added   # set only if the Include line was absent
readonly ORIG_SUFFIX=.orig-ssh-hardening              # pristine snapshot; never rotated/overwritten
readonly AUTH_KEY_FILES=(/home/pi/.ssh/authorized_keys /root/.ssh/authorized_keys)
readonly HOST_RSA_PUB=/etc/ssh/ssh_host_rsa_key.pub
readonly PW_STATE=/home/pi/.firewalla/config/ssh-hardening.passwords   # persistent; 'off' or absent

readonly CONF_FILE=/home/pi/.firewalla/config/ssh-hardening.conf   # optional user overrides
# Alert settings: the first of these that exists. The second is firewalla-huge-blocklists' (same format).
readonly NOTIFY_FILES=(/home/pi/.firewalla/config/ssh-hardening-notify.conf /home/pi/.firewalla/config/blocklists-notify.conf)
readonly ALERT_STATE=/run/$NAME.alerted     # + -KEY; when an alert was last sent

# ============================== USER SETTINGS ==============================
# HOW TO CHANGE THESE (pick one):
#
#  1. Recommended: create /home/pi/.firewalla/config/ssh-hardening.conf with
#     KEY=value lines (see ssh-hardening.conf.example in the repo). It survives
#     `git pull`, ./install.sh, reboots and firmware updates. It is parsed, not
#     executed: only the keys below are accepted, lists are space-separated.
#       ALLOW_RSA_PUBKEYS=yes
#       BACKUP_KEEP=14
#       PREF_KEX="sntrup761x25519-sha512@openssh.com curve25519-sha256"
#
#  2. Edit the defaults below in your clone's ssh-hardening.sh, then re-run
#     ./install.sh (it copies the script into post_main.d). Note `git pull`
#     will then need `git stash` first. Do NOT edit the copy in post_main.d
#     directly: the next ./install.sh overwrites it.
#
#  Changes to the conf file are applied by themselves; `check` shows the result.
#  Never edit /etc/ssh/sshd_config.d/00-firewalla-ssh-hardening.conf: it is
#  regenerated on every boot and on any drift.
#
# Algorithm lists are in preference order and are filtered at runtime to what
# the local OpenSSH supports (ML-KEM needs 9.9+, sntrup 8.5+), so listing a
# newer algorithm is harmless on older firmware. ssh-mldsa44-ed25519 (10.4+) is
# the post-quantum signature: ML-DSA and ED25519 together, so breaking one of
# them is not enough.
PREF_KEX=(mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com
    curve25519-sha256 curve25519-sha256@libssh.org diffie-hellman-group16-sha512 diffie-hellman-group18-sha512)
PREF_CIPHERS=(chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-gcm@openssh.com
    aes256-ctr aes192-ctr aes128-ctr)
PREF_MACS=(hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com umac-128-etm@openssh.com)
PREF_HOSTKEY=(ssh-ed25519 ssh-mldsa44-ed25519 rsa-sha2-512 rsa-sha2-256)
PREF_PUBKEY=(ssh-ed25519 ssh-mldsa44-ed25519 sk-ssh-ed25519@openssh.com rsa-sha2-512 rsa-sha2-256)

# RSA user keys in PubkeyAcceptedAlgorithms:
#   auto  allow RSA if sshd can enforce MIN_RSA_BITS (RequiredRSASize, OpenSSH
#         9.1+) or if an RSA user key is present; otherwise ED25519-only.
#         Re-evaluated whenever authorized_keys changes, so adding an RSA key
#         re-enables RSA automatically.
#   yes   always allow RSA (any size if sshd < 9.1).
#   no    never allow RSA. Ignored (treated as auto) unless pi has an ED25519 or ML-DSA key.
ALLOW_RSA_PUBKEYS=auto
MIN_RSA_BITS=3072      # RequiredRSASize when supported; also the preflight WEAK threshold
BACKUP_KEEP=7          # authorized_keys.bak-* backups kept by fix-crlf / restore-keys (>=1)
# ============================ END USER SETTINGS ============================

WORK=""        # temp dir holding backups for rollback
ARMED=0        # 1 while live files are being modified
PW_UNDO=0      # 1 while a new 'passwords off' is not in effect yet
CONF_BAD=0     # number of $CONF_FILE values that were refused
TMP_FILES=()   # temp files next to their targets; removed on exit
WATCHDOG=${SSH_HARDENING_WATCHDOG:-0}   # 1 when started by our systemd unit: only then alerts are sent
DRIFT=()       # what this run found changed and put right
ERRORS=()      # messages logged as err or crit
ALERTS=()      # KEY, COOLDOWN, TITLE, MESSAGE of each alert to send when the lock is free again

# conf_bad MSG... — a value in $CONF_FILE is refused; its default stays in effect. Stopping here
# instead would leave the box unhardened after a reboot, and block 'passwords on' and 'remove'.
conf_bad() { CONF_BAD=$((CONF_BAD + 1)); log err "$CONF_FILE: $*; using the default"; }

# load_conf — apply KEY=value overrides from $CONF_FILE (whitelisted keys only; never executed).
load_conf() {
    CONF_LOADED=0
    [[ -f $CONF_FILE ]] || return 0
    local line key val query n=0
    local -a list
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        [[ $line =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] \
            || { log warning "$CONF_FILE: ignoring malformed line: $line"; continue; }
        key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
        val=${val%%[[:space:]]#*}                      # strip trailing comment
        val=${val%"${val##*[![:space:]]}"}             # strip trailing space
        [[ $val =~ ^\"(.*)\"$ || $val =~ ^\'(.*)\'$ ]] && val=${BASH_REMATCH[1]}
        case $key in
            PREF_KEX|PREF_CIPHERS|PREF_MACS|PREF_HOSTKEY|PREF_PUBKEY)
                [[ $val =~ ^[a-z0-9@._,[:space:]-]+$ ]] || { conf_bad "bad algorithm list for $key"; continue; }
                case $key in
                    PREF_KEX) query="kex" ;; PREF_CIPHERS) query="cipher" ;; PREF_MACS) query="mac" ;; *) query="key-sig" ;;
                esac
                read -r -a list <<<"${val//,/ }"
                supported "$query" "${list[@]}" >/dev/null \
                    || { conf_bad "$key lists nothing this OpenSSH supports"; continue; }
                # shellcheck disable=SC2229  # intentional: read into the array named by $key
                read -r -a "$key" <<<"${val//,/ }" ;;
            ALLOW_RSA_PUBKEYS)
                [[ $val =~ ^(auto|yes|no)$ ]] || { conf_bad "ALLOW_RSA_PUBKEYS must be auto|yes|no"; continue; }
                ALLOW_RSA_PUBKEYS=$val ;;
            MIN_RSA_BITS)
                # No leading zero (bash would read it as octal); 16384 is OpenSSH's own maximum.
                if ! [[ $val =~ ^[1-9][0-9]{3,4}$ ]] || (( val < 2048 || val > 16384 )); then
                    conf_bad "MIN_RSA_BITS must be 2048 to 16384"; continue
                fi
                MIN_RSA_BITS=$val ;;
            BACKUP_KEEP)
                [[ $val =~ ^[1-9][0-9]{0,3}$ ]] || { conf_bad "BACKUP_KEEP must be 1 to 9999"; continue; }
                BACKUP_KEEP=$val ;;
            *) log warning "$CONF_FILE: unknown setting $key ignored"; continue ;;
        esac
        n=$((n + 1))
    done <"$CONF_FILE"
    CONF_LOADED=$n
}

# log LEVEL MSG... — syslog (sudo journalctl -t firewalla-ssh-hardening) + stderr when interactive.
# Errors go to stderr without a terminal too (`ssh pi@fw ssh-hardening.sh ...`), except under
# systemd, where they are in the journal already.
log() {
    local lvl=$1; shift
    [[ $lvl != err && $lvl != crit ]] || ERRORS+=("$*")
    logger -t "$NAME" -p "auth.$lvl" -- "$*" || true
    if [[ -t 2 ]] || { [[ $lvl == err || $lvl == crit ]] && [[ -z ${INVOCATION_ID:-} ]]; }; then
        printf '[%s] %s\n' "$lvl" "$*" >&2 || true
    fi
    return 0
}

# die CODE MSG... — log and exit.
die() { local rc=$1; shift; log err "$*"; exit "$rc"; }

# supported QUERY ALG... — print comma-joined subset of ALGs listed by `ssh -Q QUERY`, in given order.
supported() {
    local q=$1 avail a out=(); shift
    avail=$(ssh -Q "$q" 2>/dev/null) || return 1
    for a in "$@"; do grep -qxF -- "$a" <<<"$avail" && out+=("$a"); done
    (( ${#out[@]} )) || return 1
    local IFS=,; printf '%s' "${out[*]}"
}

# probe KEY=VALUE — true if this sshd accepts the directive on top of the current config.
probe() { sshd -t -o "$1" >/dev/null 2>&1; }

# make_work — create the private work directory (once).
make_work() { [[ -n $WORK ]] || WORK=$(mktemp -d); }

# replace_file SRC DST — atomically make DST a copy of SRC (SRC's mode, owner and time). Checks
# every step itself, so it is safe in an `if`/`||`, where set -e is off. On failure (disk full,
# say) returns 1 with DST untouched: never a truncated sshd_config or authorized_keys.
replace_file() {
    local tmp
    tmp=$(mktemp "$2.XXXXXX") || return 1
    TMP_FILES+=("$tmp")
    if cp -p -- "$1" "$tmp" && cmp -s -- "$1" "$tmp" && sync -- "$tmp" && mv -f -- "$tmp" "$2"; then return 0; fi
    rm -f -- "$tmp"
    return 1
}

# key_inventory — "TYPE BITS SOURCE FINGERPRINT COMMENT..." per authorized key and the RSA host key.
key_inventory() {
    local f
    for f in "${AUTH_KEY_FILES[@]}" "$HOST_RSA_PUB"; do
        [[ -s $f ]] || continue
        ssh-keygen -lf "$f" 2>/dev/null | awk -v src="$f" '{t=$NF; gsub(/[()]/,"",t); c=""; for (i=3; i<NF; i++) c=c (c?" ":"") $i; print t, $1, src, $2, c}' || true
    done
}

# pq_key_ok TYPE — true for a post-quantum key TYPE as `ssh-keygen -l` prints it (MLDSA44-ED25519)
# whose algorithm (ssh-mldsa44-ed25519) is in PREF_PUBKEY. One OpenSSH adds later counts once it is
# listed there; until then it is a non-policy type, which never locks anyone out.
pq_key_ok() { [[ $1 == MLDSA* && " ${PREF_PUBKEY[*]} " == *" ssh-${1,,} "* ]]; }

# assess_keys — set PUBKEY_SAFE / RSA_SAFE / RSA_USER_KEYS / PI_ED25519 so restrictions never lock out a key.
assess_keys() {
    PUBKEY_SAFE=1 RSA_SAFE=1 RSA_USER_KEYS=0 PI_ED25519=0
    local t b src
    while read -r t b src _; do
        pq_key_ok "$t" && t=ED25519
        case $t in
            ED25519|ED25519-SK) [[ $src == "${AUTH_KEY_FILES[0]}" ]] && PI_ED25519=1 ;;
            RSA) [[ $src == "$HOST_RSA_PUB" ]] || RSA_USER_KEYS=1
                 (( b >= MIN_RSA_BITS )) || { RSA_SAFE=0; log warning "RSA-$b key in $src < $MIN_RSA_BITS: skipping RequiredRSASize"; } ;;
            *) PUBKEY_SAFE=0; log warning "$t key in $src: skipping PubkeyAcceptedAlgorithms to avoid lockout" ;;
        esac
    done < <(key_inventory)
}

# pubkey_list_ok LIST — true if the comma-joined PubkeyAcceptedAlgorithms LIST accepts one of pi's login keys.
pubkey_list_ok() {
    local t b
    while read -r t b _; do
        case $t in
            ED25519)    [[ ,$1, == *,ssh-ed25519,* ]] && return 0 ;;
            ED25519-SK) [[ ,$1, == *,sk-ssh-ed25519@openssh.com,* ]] && return 0 ;;
            RSA)        (( b >= MIN_RSA_BITS )) && [[ ,$1, == *,rsa-sha2-* ]] && return 0 ;;
            MLDSA*)     [[ ,$1, == *",ssh-${t,,},"* ]] && return 0 ;;
        esac
    done < <(pi_login_keys)
    return 1
}

# hostkey_list_ok LIST — true if sshd has a host key it can load that the comma-joined
# HostKeyAlgorithms LIST offers. Without one every connection ends before login, and `sshd -t` does
# not notice: a key file cut short by a power loss is skipped with a warning as long as one loads.
hostkey_list_ok() {
    local eff f t _
    eff=$(sshd -T 2>/dev/null) || return 1
    while read -r _ f; do
        read -r t _ < <(ssh-keygen -y -P '' -f "$f" 2>/dev/null </dev/null) || continue
        case $t in
            ssh-rsa) [[ ,$1, == *,rsa-sha2-* ]] && return 0 ;;
            ?*)      [[ ,$1, == *,"$t",* ]] && return 0 ;;
        esac
    done < <(grep -i '^hostkey ' <<<"$eff")   # newer sshd -T prints "HostKey"
    return 1
}

# build_dropin — emit the drop-in for this host's OpenSSH and key inventory on stdout.
build_dropin() {
    local kex ciphers macs hka pka
    kex=$(supported kex "${PREF_KEX[@]}")              || die 3 "no policy KEX supported by local ssh"
    ciphers=$(supported cipher "${PREF_CIPHERS[@]}")   || die 3 "no policy cipher supported"
    macs=$(supported mac "${PREF_MACS[@]}")            || die 3 "no policy MAC supported"
    hka=$(supported key-sig "${PREF_HOSTKEY[@]}")      || die 3 "no policy host key alg supported"
    assess_keys
    local req_rsa=0 allow_rsa=1 a pk=()
    probe "RequiredRSASize=$MIN_RSA_BITS" && req_rsa=1
    (( req_rsa )) || log info "RequiredRSASize unsupported by $(ssh -V 2>&1 | cut -d, -f1) (needs OpenSSH 9.1+)"
    case $ALLOW_RSA_PUBKEYS in
        yes) allow_rsa=1 ;;
        no)  if (( PI_ED25519 )); then allow_rsa=0
             else log warning "ALLOW_RSA_PUBKEYS=no ignored: pi has no ED25519 or ML-DSA key (treating as auto)"
                  (( req_rsa || RSA_USER_KEYS )) || allow_rsa=0; fi ;;
        *)   (( req_rsa || RSA_USER_KEYS )) || allow_rsa=0 ;;
    esac
    (( allow_rsa )) || log info "no RSA user keys and no RequiredRSASize: PubkeyAcceptedAlgorithms is ED25519-only"
    for a in "${PREF_PUBKEY[@]}"; do
        (( allow_rsa )) || [[ $a != rsa-* ]] && pk+=("$a")
    done
    pka=$(supported key-sig ${pk[@]+"${pk[@]}"}) || pka=""
    if [[ -z $pka ]] || ! pubkey_list_ok "$pka"; then
        log warning "PubkeyAcceptedAlgorithms '${pka}' would refuse every key pi can log in with: skipping it to avoid lockout"
        PUBKEY_SAFE=0
    fi

    printf '# Managed by %s; regenerated on boot and on drift. Do not edit.\n' "$NAME"
    printf 'KexAlgorithms %s\n' "$kex"
    printf 'Ciphers %s\n' "$ciphers"
    printf 'MACs %s\n' "$macs"
    if hostkey_list_ok "$hka"; then
        printf 'HostKeyAlgorithms %s\n' "$hka"
    else
        log err "none of sshd's host keys fits HostKeyAlgorithms '$hka': skipping it to avoid lockout (missing or damaged key in /etc/ssh? 'ssh-keygen -A' creates missing ones)"
    fi
    if (( PUBKEY_SAFE )) && probe "PubkeyAcceptedAlgorithms=$pka"; then
        printf 'PubkeyAcceptedAlgorithms %s\n' "$pka"
    fi
    if (( allow_rsa && RSA_SAFE && req_rsa )); then
        printf 'RequiredRSASize %s\n' "$MIN_RSA_BITS"
    fi
    if passwords_disabled; then
        printf 'PasswordAuthentication no\n'
        if probe KbdInteractiveAuthentication=no; then printf 'KbdInteractiveAuthentication no\n'
        else printf 'ChallengeResponseAuthentication no\n'; fi
    fi
    # DHEat mitigation: cap unauthenticated connections (PerSource* needs OpenSSH 9.8+ or a backport)
    printf 'MaxStartups 10:30:60\n'
    if probe PerSourceMaxStartups=3 && probe PerSourceNetBlockSize=32:128; then
        printf 'PerSourceMaxStartups 3\nPerSourceNetBlockSize 32:128\n'
    fi
}

# ensure_include — put the Include as line 1 of sshd_config (first match wins). True if changed.
# Called as `ensure_include && ...`, where set -e is off: every step is checked here.
ensure_include() {
    # Empty means a writer is between truncating and writing it; don't make that permanent.
    [[ -s $SSHD_CONFIG ]] || die 1 "$SSHD_CONFIG is empty or missing; not touching it"
    [[ $(head -n1 "$SSHD_CONFIG") == "$INCLUDE_LINE" ]] && return 1
    local new=$WORK/sshd_config.new
    cp -p -- "$SSHD_CONFIG" "$new" || die 1 "cannot copy $SSHD_CONFIG"
    # grep exits 1 when nothing is left to print, 2 on a read or write error.
    { printf '%s\n' "$INCLUDE_LINE" && { grep -vxF -- "$INCLUDE_LINE" "$SSHD_CONFIG" || [[ $? -eq 1 ]]; }; } >"$new" \
        || die 1 "cannot write $new"
    grep -qxF -- "$INCLUDE_LINE" "$SSHD_CONFIG" || : >"$INCLUDE_MARKER"
    : >"$RELOAD_PENDING" || die 1 "cannot write $RELOAD_PENDING"
    replace_file "$new" "$SSHD_CONFIG" || die 1 "cannot replace $SSHD_CONFIG (disk full?); it was left unchanged"
}

# rollback — restore sshd_config and the drop-in from $WORK backups.
rollback() {
    ARMED=0
    [[ -n $WORK && -f $WORK/sshd_config ]] || return 0
    local bad=0
    cmp -s -- "$WORK/sshd_config" "$SSHD_CONFIG" || replace_file "$WORK/sshd_config" "$SSHD_CONFIG" || bad=1
    if [[ ! -f $WORK/dropin ]]; then rm -f "$DROPIN" || bad=1
    elif ! cmp -s -- "$WORK/dropin" "$DROPIN"; then replace_file "$WORK/dropin" "$DROPIN" || bad=1; fi
    if (( bad )); then log crit "could not roll back sshd config; check $SSHD_CONFIG and $DROPIN before closing this session"
    else log err "rolled back sshd config"; fi
}

on_err() { local rc=$? line=$1; (( ARMED )) && rollback; log err "failed at line $line (rc=$rc)"; exit 1; }

# cleanup — EXIT trap; also runs when a signal ends the script (see main), which would otherwise
# leave a half-applied, possibly invalid config for the next sshd start.
cleanup() {
    local rc=$?
    trap - ERR
    (( ARMED )) && rollback
    if (( rc != 0 && PW_UNDO )); then
        rm -f "$PW_STATE"
        log err "'passwords off' did not complete, so it was not saved"
    fi
    (( ${#TMP_FILES[@]} )) && rm -f -- "${TMP_FILES[@]}"
    [[ -n $WORK ]] && rm -rf -- "$WORK"
    [[ $WATCHDOG != 1 ]] || report "$rc"
    return 0
}

# alert KEY COOLDOWN TITLE MESSAGE — have an alert sent at the end of a watchdog run, unless one with
# this KEY went out less than COOLDOWN seconds ago.
alert() { ALERTS+=("$@"); }

# report RC — end of a watchdog run: queue what happened, then send it. After the lock is released:
# a slow server must not keep `passwords on` waiting.
report() {
    local rc=$1 sent now
    set +e
    if (( ${#DRIFT[@]} && rc == 0 )); then
        alert drift 3600 "SSH settings corrected" "$(printf '%s\n' "${DRIFT[@]}")
sshd uses the hardened settings again. If you changed authorized_keys or ssh-hardening.conf yourself, this is only a confirmation. Log: sudo journalctl -t $NAME"
    elif (( rc && rc < 128 && ${#ALERTS[@]} == 0 )); then     # 128+: stopped, e.g. by 'remove'
        alert failed 72000 "SSH hardening has a problem" "$(printf '%s\n' "${ERRORS[@]:0:4}")
See: $PMD check"
    fi
    (( rc )) || rm -f "$ALERT_STATE-failed"
    exec 9>&-
    set -- ${ALERTS[@]+"${ALERTS[@]}"}
    now=$(date +%s)
    while (( $# >= 4 )); do
        sent=$(stat -c %Y "$ALERT_STATE-$1" 2>/dev/null) || sent=0
        # A time in the future was noted with a wrong clock.
        if (( sent > now || now - sent >= $2 )) && send_alert "$1" "$3" "$4"; then : >"$ALERT_STATE-$1"; fi
        shift 4
    done
}

# load_notify — read the alert settings. Parsed, never executed: pi can write the file and this runs
# as root. Returns 1 with NOTIFY_PROBLEM set if alerts are off or a value can't be used.
load_notify() {
    local f file="" line key val
    NOTIFY_URL="" NOTIFY_KIND=ntfy NOTIFY_TOKEN="" NOTIFY_PROBLEM=""
    for f in "${NOTIFY_FILES[@]}"; do [[ ! -f $f ]] || { file=$f; break; }; done
    if [[ -z $file ]]; then NOTIFY_PROBLEM="there is no ${NOTIFY_FILES[0]}"; return 1; fi
    while IFS= read -r line || [[ -n $line ]]; do
        [[ $line =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*[^[:space:]])[[:space:]]*$ ]] || continue
        key=${BASH_REMATCH[1]} val=${BASH_REMATCH[2]}
        [[ $val =~ ^\"(.*)\"$ || $val =~ ^\'(.*)\'$ ]] && val=${BASH_REMATCH[1]}
        case $key in NOTIFY_URL|NOTIFY_KIND|NOTIFY_TOKEN) printf -v "$key" '%s' "$val" ;; esac
    done <"$file"
    if ! [[ $NOTIFY_URL =~ ^https?://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]; then
        NOTIFY_PROBLEM="NOTIFY_URL in $file must be an address such as https://ntfy.sh/your-topic"
    elif ! [[ $NOTIFY_KIND =~ ^(ntfy|webhook)$ ]]; then
        NOTIFY_PROBLEM="NOTIFY_KIND in $file must be ntfy or webhook"
    elif ! [[ $NOTIFY_TOKEN =~ ^[A-Za-z0-9._~+/=-]{0,512}$ ]]; then
        NOTIFY_PROBLEM="NOTIFY_TOKEN in $file has characters a token can't have"
    fi
    [[ -z $NOTIFY_PROBLEM ]]
}

# quoted TEXT — TEXT as a JSON string, which is also how curl's config file quotes.
quoted() {
    local t=${1//\\/\\\\}
    t=${t//\"/\\\"}; t=${t//$'\n'/\\n}; t=${t//$'\t'/ }
    printf '"%s"' "$(tr -cd ' -~' <<<"$t")"
}

# send_alert KEY TITLE MESSAGE — up to three tries. curl gets everything on stdin, since any user can
# read a command line; only the server is logged, because the topic works like a password.
send_alert() {
    local title="Firewalla: $2" body header answer="" code="" try server
    local -a headers
    if ! load_notify; then
        [[ $NOTIFY_PROBLEM == "there is no "* ]] || log warning "no alert sent: $NOTIFY_PROBLEM"
        return 1
    fi
    server=$(grep -oE '^https?://[^/]+' <<<"$NOTIFY_URL")
    if [[ $NOTIFY_KIND == ntfy ]]; then
        headers=("Title: $title" "Priority: high" "Tags: warning" "Content-Type: text/plain; charset=utf-8")
        body=$3
    else
        headers=("Content-Type: application/json")
        body="{\"key\":\"ssh_$1\",\"title\":$(quoted "$title"),\"message\":$(quoted "$3"),\"state\":\"firing\",\"source\":\"ssh-hardening.sh\"}"
    fi
    [[ -z $NOTIFY_TOKEN ]] || headers+=("Authorization: Bearer $NOTIFY_TOKEN")
    for try in 1 2 3; do
        (( try == 1 )) || sleep 5
        # -q: a ~/.curlrc must not make it follow redirects, which would take the token along.
        answer=$({
            printf 'url = %s\n' "$(quoted "$NOTIFY_URL")"
            for header in "${headers[@]}"; do printf 'header = %s\n' "$(quoted "$header")"; done
            printf 'data-raw = %s\n' "$(quoted "$body")"
        } | curl -q -sSg --proto '=http,https' --connect-timeout 10 --max-time 20 -o /dev/null \
            -w '\nhttp_code=%{http_code}\n' -K - 2>&1) || true
        code=$(sed -n 's/^http_code=//p' <<<"$answer")
        case $code in
            2??) log notice "alert sent to $server: $title"; return 0 ;;
            408|429) ;;
            4??) break ;;
        esac
    done
    [[ $code =~ ^[1-9] ]] && code="HTTP $code" || code=${answer%%$'\n'*}
    log warning "could not send an alert to $server: ${code:-curl failed}"
    return 1
}

test_alert() {
    load_notify || die 3 "alerts are off: $NOTIFY_PROBLEM"
    send_alert test "test from ssh-hardening.sh" "Alerts about the SSH hardening work." || die 1 "the test alert could not be sent"
    echo "Test alert sent."
}

# dropin_drift OLD NEW — names of the directives that differ between two versions of the drop-in.
dropin_drift() {
    awk 'NR == FNR { if (!/^#/) old[$1] = $0; next }
         /^#/ { next }
         { if (old[$1] != $0) print $1; delete old[$1] }
         END { for (k in old) if (k != "") print k }' "$1" "$2" | sort | paste -sd, | sed 's/,/, /g'
}

reload_sshd() {
    if systemctl is-active --quiet ssh.service; then
        systemctl reload ssh.service
    elif systemctl is-active --quiet ssh.socket; then
        :   # socket-activated: next sshd start reads the new config
    else
        log warning "ssh not active; config staged for next start"
    fi
}

# verify — every directive in the drop-in must be what `sshd -T` reports as effective.
verify() {
    local eff key val got bad=0
    [[ -f $DROPIN ]] || { log err "drop-in missing: $DROPIN"; return 1; }
    # sshd -T reads the files, not the running daemon.
    [[ ! -e $RELOAD_PENDING ]] || { log err "config was written but sshd has not been reloaded on it (fix: enforce)"; bad=1; }
    [[ $(head -n1 "$SSHD_CONFIG") == "$INCLUDE_LINE" ]] || { log err "Include not at top of $SSHD_CONFIG"; bad=1; }
    eff=$(sshd -T 2>/dev/null) || { log err "sshd -T failed"; return 1; }
    while read -r key val; do
        [[ -z $key || $key == \#* ]] && continue
        if ! grep -qixF -- "$key $val" <<<"$eff"; then
            got=$(grep -i "^$key " <<<"$eff" | cut -d' ' -f2- || true)
            log err "drift: $key want '$val' got '${got:-<unset>}' (another config overrides?)"
            bad=1
        fi
    done <"$DROPIN"
    if passwords_disabled; then
        got=$(match_passwords)
        [[ -z $got ]] || { log err "password login is off, but a Match block turns it back on for some connections: $got"; bad=1; }
    fi
    return "$bad"
}

# enforce — converge live config to policy; reload only when something changed.
enforce() {
    local changed=0 out
    install -d -o root -g root -m 0755 "$DROPIN_DIR"
    make_work
    cp -p "$SSHD_CONFIG" "$WORK/sshd_config"
    [[ -f $DROPIN ]] && cp -p "$DROPIN" "$WORK/dropin"
    build_dropin >"$WORK/new.conf"
    chown root:root "$WORK/new.conf"; chmod 0644 "$WORK/new.conf"

    # Files of an earlier run that died before its reload look unchanged now.
    if [[ -e $RELOAD_PENDING ]]; then
        log notice "an earlier run did not get to reload sshd; reloading now"
        changed=1
    fi
    if ! cmp -s "$WORK/new.conf" "$DROPIN"; then
        # First check the combination away from the live files (first match wins, as with the Include).
        cat "$WORK/new.conf" "$SSHD_CONFIG" >"$WORK/candidate"
        out=$(sshd -t -f "$WORK/candidate" 2>&1) || die 1 "sshd -t rejected config, nothing changed: $out"
    fi

    ARMED=1
    if ! cmp -s "$WORK/new.conf" "$DROPIN"; then
        if [[ -f $WORK/dropin ]]; then DRIFT+=("Changed in $DROPIN: $(dropin_drift "$WORK/dropin" "$WORK/new.conf")")
        else DRIFT+=("$DROPIN was gone"); fi
        : >"$RELOAD_PENDING"
        replace_file "$WORK/new.conf" "$DROPIN" || die 1 "cannot write $DROPIN (disk full?)"
        changed=1
    fi
    if ensure_include; then changed=1; DRIFT+=("$SSHD_CONFIG was changed: the hardened settings were no longer read first"); fi

    if (( changed )); then
        out=$(sshd -t 2>&1) || die 1 "sshd -t rejected config: $out"   # cleanup rolls back
        reload_sshd
        rm -f "$RELOAD_PENDING"
        log notice "hardening applied"
    fi
    ARMED=0
    verify || die 2 "effective sshd config does not match policy"
}

# install_bin — refresh the root-owned copy the watchdog runs. Must happen BEFORE enforce:
# enforce's writes trigger the .path unit, and a stale (older) copy would regenerate
# the old policy over the new one during upgrades.
install_bin() {
    install -o root -g root -m 0755 "$(readlink -f "$0")" "$BIN.tmp"
    mv -f "$BIN.tmp" "$BIN"
}

# install_watchdog — runtime units re-enforce on file change and hourly (gone on reboot; reinstalled by post_main.d).
install_watchdog() {
    install -d "$UNIT_DIR"

    cat >"$UNIT_DIR/$NAME.service" <<EOF
[Unit]
Description=Re-enforce Firewalla SSH crypto hardening
StartLimitIntervalSec=60
StartLimitBurst=10

[Service]
Type=oneshot
Environment=SSH_HARDENING_WATCHDOG=1
# Self-heal: if the /usr/local/sbin copy is gone (overlay reset without reboot),
# run the persistent post_main.d copy's apply, which reinstalls copy + units.
ExecStart=/bin/bash -c 'if [ -x $BIN ]; then exec $BIN enforce; else logger -t $NAME -p auth.warning "watchdog copy missing; self-healing via $PMD apply"; exec $PMD apply; fi'
PrivateTmp=yes
ProtectHome=read-only
NoNewPrivileges=yes
EOF

    cat >"$UNIT_DIR/$NAME.path" <<EOF
[Unit]
Description=Watch sshd config, authorized_keys and our settings for changes

[Path]
PathChanged=$SSHD_CONFIG
PathChanged=$DROPIN_DIR
$(printf 'PathChanged=%s\n' "${AUTH_KEY_FILES[@]}")
PathChanged=$CONF_FILE
Unit=$NAME.service
EOF

    cat >"$UNIT_DIR/$NAME.timer" <<EOF
[Unit]
Description=Periodic SSH hardening enforcement

[Timer]
OnActiveSec=5min
OnUnitActiveSec=1h
AccuracySec=1min
Unit=$NAME.service
EOF

    systemctl daemon-reload
    systemctl restart "$NAME.path" "$NAME.timer"
    log info "watchdog units active"
}

# revive_watchdog — restart a watchdog unit systemd gave up on. More than StartLimitBurst changes
# in a minute put the .path (or .timer) unit in "failed", where it stays until someone starts it.
revive_watchdog() {
    local u
    for u in path timer; do
        [[ -f $UNIT_DIR/$NAME.$u ]] || continue
        systemctl is-active --quiet "$NAME.$u" && continue
        systemctl reset-failed "$NAME.$u" "$NAME.service" 2>/dev/null || true
        if systemctl start "$NAME.$u"; then log notice "restarted $NAME.$u"
        else log warning "could not restart $NAME.$u"; fi
    done
}

remove() {
    make_work
    # The service too: a run waiting for our lock would put everything back afterwards.
    systemctl stop "$NAME.path" "$NAME.timer" "$NAME.service" 2>/dev/null || true
    rm -f "$UNIT_DIR/$NAME".{service,path,timer} "$BIN"
    systemctl daemon-reload || log warning "daemon-reload failed; continuing removal"
    rm -f "$DROPIN"
    if [[ -f $INCLUDE_MARKER ]] && [[ $(head -n1 "$SSHD_CONFIG") == "$INCLUDE_LINE" ]]; then
        cp -p "$SSHD_CONFIG" "$WORK/sshd_config.new"
        tail -n +2 "$SSHD_CONFIG" >"$WORK/sshd_config.new"
        replace_file "$WORK/sshd_config.new" "$SSHD_CONFIG" || die 1 "cannot replace $SSHD_CONFIG; run remove again"
    fi
    rm -f "$INCLUDE_MARKER"
    sshd -t || die 1 "sshd -t rejects the remaining config: sshd keeps running with the hardened one. Fix it, then run remove again"
    reload_sshd
    rm -f "$RELOAD_PENDING"
    log notice "removed for this boot; delete post_main.d/ssh-hardening.sh to make it permanent"
}

# watchdog_health — print watchdog status lines; return 1 if anything is missing or stale.
watchdog_health() {
    local u bad=0
    for u in "$NAME.path" "$NAME.timer"; do
        if systemctl is-active --quiet "$u" 2>/dev/null; then echo "watchdog: $u active"
        else echo "WATCHDOG: $u NOT active"; bad=1; fi
    done
    if [[ ! -x $BIN ]]; then
        echo "WATCHDOG: $BIN missing"; bad=1
    elif [[ -f $PMD ]] && ! cmp -s "$BIN" "$PMD"; then
        echo "WATCHDOG: $BIN differs from $PMD (outdated copy)"; bad=1
    fi
    (( bad )) && echo "WATCHDOG: fix with: $PMD apply"
    return "$bad"
}

check() {
    if verify; then
        if (( CONF_LOADED )); then echo "config: $CONF_LOADED override(s) from $CONF_FILE"; fi
        echo "PASS ($NAME $VERSION)"; sshd -T | grep -iE '^(kexalgorithms|ciphers|macs|hostkeyalgorithms|pubkeyacceptedalgorithms|requiredrsasize|maxstartups|persource|passwordauthentication)'
        watchdog_health || { log warning "policy OK but watchdog not healthy"; exit 6; }
    else
        echo "FAIL (sudo journalctl -t $NAME -b)"; watchdog_health || true; exit 2
    fi
}

# pi_login_lines — pi's authorized_keys entries that can open a normal login now, options removed.
# Left out: forced-command keys (command=, e.g. one that only runs `ntp-ctl status`), cert-authority
# lines and entries past their expiry-time. sshd accepts or skips those, but none gets pi a shell.
pi_login_lines() {
    local line opts exp now
    while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        [[ $line =~ ^[[:space:]]*(#|$) ]] && continue
        opts=""
        if ! [[ $line =~ ^[[:space:]]*(ssh-|ecdsa-|sk-) ]]; then
            [[ $line =~ ^(.*[[:space:]])((ssh-|ecdsa-|sk-)[^[:space:]]+[[:space:]]+AAAA.*)$ ]] || continue
            opts=${BASH_REMATCH[1],,} line=${BASH_REMATCH[2]}
        fi
        [[ $opts =~ (^|,)[[:space:]]*(command=|cert-authority) ]] && continue
        if [[ $opts =~ expiry-time=\"([0-9]{8,14})(z?)\" ]]; then
            exp=${BASH_REMATCH[1]}000000
            if [[ ${BASH_REMATCH[2]} == z ]]; then now=$(date -u +%Y%m%d%H%M%S); else now=$(date +%Y%m%d%H%M%S); fi
            [[ ${exp:0:14} > $now ]] || continue      # same width, so text order is time order
        fi
        printf '%s\n' "$line"
    done <"${AUTH_KEY_FILES[0]}"
}

# strict_modes_ok — false if sshd (StrictModes) ignores pi's authorized_keys: it, ~/.ssh or ~ is
# writable by others, or owned by someone else.
strict_modes_ok() {
    local f=${AUTH_KEY_FILES[0]} eff p mode uid pi_uid
    eff=$(sshd -T 2>/dev/null) || eff=""
    grep -qix 'strictmodes no' <<<"$eff" && return 0
    pi_uid=$(id -u pi 2>/dev/null) || pi_uid=""
    for p in "$f" "${f%/*}" "${f%/.ssh/*}"; do
        read -r mode uid < <(stat -Lc '%a %u' -- "$p") || return 1
        if (( 8#$mode & 8#022 )) || [[ -n $pi_uid && $uid != 0 && $uid != "$pi_uid" ]]; then
            log warning "sshd ignores $f: $p has mode $mode, owner uid $uid (fix: chmod go-w, chown pi)"
            return 1
        fi
    done
}

# sshd_reads_keys — false if sshd accepts no key from pi's authorized_keys, whatever is in it: public
# key login is off, or AuthorizedKeysFile points elsewhere. Asked for pi, so `Match User pi` counts.
sshd_reads_keys() {
    local eff line f
    local -a files
    eff=$(sshd -T -C user=pi,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22 2>/dev/null) || return 0
    if grep -qix 'pubkeyauthentication no' <<<"$eff"; then
        log warning "sshd has PubkeyAuthentication off for pi: no key can log in"
        return 1
    fi
    line=$(grep -im1 '^authorizedkeysfile ' <<<"$eff") || line="authorizedkeysfile none"   # 10.5 leaves "none" out
    read -r -a files <<<"${line#* }"
    for f in "${files[@]}"; do
        f=${f//"%h"/"/home/pi"}; f=${f//"%u"/pi}
        [[ $f == /* ]] || f=/home/pi/$f
        [[ $f == "${AUTH_KEY_FILES[0]}" ]] && return 0
    done
    log warning "sshd reads pi's keys from '${line#* }' (AuthorizedKeysFile), not from ${AUTH_KEY_FILES[0]}"
    return 1
}

# match_passwords — "FILE:LINE" of every Match block entry that turns a password login on. Match beats
# the drop-in wherever it stands, and `sshd -T` leaves Match blocks out.
match_passwords() {
    local f files=("$SSHD_CONFIG")
    for f in "$DROPIN_DIR"/*.conf; do [[ -f $f && $f != "$DROPIN" ]] && files+=("$f"); done
    awk '
        FNR == 1 { inmatch = 0 }
        { line = tolower($0); sub(/^[ \t]+/, "", line) }
        line ~ /^match[ \t=]/ { inmatch = 1; next }
        inmatch && line ~ /^(password|kbdinteractive|challengeresponse|keyboardinteractive)authentication[ \t=]+"?yes/ {
            printf "%s%s:%d", (n++ ? ", " : ""), FILENAME, FNR
        }' "${files[@]}" 2>/dev/null || true
}

# pi_login_keys — "TYPE BITS" per entry of pi_login_lines.
pi_login_keys() {
    [[ -s ${AUTH_KEY_FILES[0]} ]] || return 0
    local lines; lines=$(pi_login_lines) || return 0
    [[ -n $lines ]] || return 0
    ssh-keygen -lf - <<<"$lines" 2>/dev/null | awk '{t=$NF; gsub(/[()]/,"",t); print t, $1}' || true
}

# has_pi_key — true if pi can log in with >=1 key the policy accepts.
has_pi_key() {
    local t b found=1
    while read -r t b _; do
        pq_key_ok "$t" && found=0
        case $t in
            ED25519|ED25519-SK) found=0 ;;
            RSA) (( b >= MIN_RSA_BITS )) && found=0 ;;
        esac
    done < <(pi_login_keys)
    (( found == 0 )) && sshd_reads_keys && strict_modes_ok
}

# key_howto — instructions printed whenever the key gate stops the script.
key_howto() {
    cat >&2 <<EOF
STOPPED: pi has no usable ED25519 or RSA>=$MIN_RSA_BITS login key in ${AUTH_KEY_FILES[0]}
(forced-command, expired and cert-authority entries don't count, nor does any key while sshd is set
not to accept it: sudo journalctl -t $NAME -b). Nothing was hardened. Set up key login first, from your computer (not the Firewalla):
  ssh-keygen -t ed25519
  ssh-copy-id pi@<firewalla-ip>
  ssh pi@<firewalla-ip>      # must log in without the SSH password
Then re-run: $0
EOF
}

# passwords_back_on — safety valve: take only the password lines out of the live drop-in and
# reload. The crypto policy stays; the whole drop-in goes only if that is not possible.
passwords_back_on() {
    make_work
    : >"$RELOAD_PENDING" || true
    if ! { cp -p -- "$DROPIN" "$WORK/pw-on" \
           && { grep -vE '^(PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication) ' \
                    "$DROPIN" || [[ $? -eq 1 ]]; } >"$WORK/pw-on" \
           && replace_file "$WORK/pw-on" "$DROPIN" && sshd -t; }; then
        rm -f "$DROPIN"
    fi
    if sshd -t && reload_sshd; then
        rm -f "$RELOAD_PENDING"
        log crit "pi has no usable key while passwords were off: password login restored"
        alert passwords 3600 "SSH password login is back on" "pi has no usable key in ${AUTH_KEY_FILES[0]} any more, so password login was turned back on to keep you from being locked out. If you didn't remove your key, find out who did. It is turned off again once a usable key is back."
    else   # RELOAD_PENDING stays: require_pi_key tries again on the next run
        log crit "pi has no usable key and sshd could not be reloaded: password login is STILL OFF; the next run tries again (at once: enforce)"
        alert passwords 3600 "you may be locked out of SSH" "pi has no usable key in ${AUTH_KEY_FILES[0]} any more, and password login could not be turned back on because sshd could not be reloaded. Every hour it is tried again. Keep any open SSH session open."
    fi
}

# require_pi_key — gate for apply/enforce: refuse to harden until key login exists.
require_pi_key() {
    has_pi_key && return 0
    if [[ -f $DROPIN || -e $RELOAD_PENDING ]]; then
        # Already hardened: authorized_keys may be caught between truncate and write. Look again.
        local _
        for _ in 1 2 3; do sleep 1; has_pi_key && return 0; done
        # Never leave password login off with no usable key. A pending reload counts too: the file
        # may have been put right by a run that could not reload sshd.
        if [[ -e $RELOAD_PENDING ]] || grep -qx 'PasswordAuthentication no' "$DROPIN"; then passwords_back_on; fi
    fi
    log err "no policy-compatible key for pi; hardening not applied"
    key_howto
    exit 4
}

# passwords_disabled — true if the user opted out of password login (state survives reboot).
passwords_disabled() { [[ -f $PW_STATE ]] && [[ $(tr -d '[:space:]' <"$PW_STATE") == off ]]; }

# passwords_cmd on|off|status [--yes] — toggle password SSH login, with lockout warning on 'off'.
passwords_cmd() {
    local action=${1:-status} yes=${2:-} reply over
    case $action in
        status)
            if passwords_disabled; then
                echo "configured: off"
                over=$(match_passwords)
                [[ -z $over ]] || echo "WARNING: a Match block turns password login back on for some connections: $over"
            else echo "configured: on"; password_advisory; fi
            sshd -T 2>/dev/null | grep -iE '^(passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication) ' | sed 's/^/effective:  /' || true
            ;;
        on)
            rm -f "$PW_STATE"
            log notice "password SSH login re-enabled by user"
            require_pi_key
            enforce
            echo "Password login ON."
            ;;
        off)
            require_pi_key
            over=$(match_passwords)
            [[ -z $over ]] || die 2 "nothing was changed: a Match block turns password login back on for some connections, whatever this script sets. Remove it first: $over"
            cat >&2 <<'WARN'
WARNING: disabling SSH password login.
  - If your key is lost, or authorized_keys is wiped, you may be LOCKED OUT
    and need to reflash the Firewalla.
  - Firewalla Remote Support most likely relies on password login. Run
    'ssh-hardening.sh passwords on' BEFORE asking Firewalla for support.
  - Keep this session open and test a NEW key login before logging out.
  - Safety valve: if pi's last usable key disappears, the watchdog turns
    password login back on automatically.
WARN
            if [[ $yes != --yes ]]; then
                [[ -t 0 ]] || die 5 "refusing without a terminal; pass --yes to confirm"
                read -r -p "Type 'disable' to continue: " reply
                [[ $reply == disable ]] || { echo "Aborted; nothing changed."; exit 5; }
            fi
            # Not remembered if enforce fails: the watchdog would switch passwords off later,
            # after the user was told it did not work.
            passwords_disabled || PW_UNDO=1
            make_work
            printf 'off\n' >"$WORK/pw-state"
            chmod 0644 "$WORK/pw-state"; chown pi:pi "$WORK/pw-state" 2>/dev/null || true
            replace_file "$WORK/pw-state" "$PW_STATE" || die 1 "cannot write $PW_STATE"
            enforce
            PW_UNDO=0
            log warning "password SSH login disabled by user"
            echo "Password login OFF. Test a new key login now."
            ;;
        *) usage >&2; exit 3 ;;
    esac
}

# password_advisory — report (never change) password/keyboard-interactive auth status.
password_advisory() {
    local eff
    eff=$(sshd -T 2>/dev/null) || return 0
    grep -qiE '^(passwordauthentication|kbdinteractiveauthentication) yes' <<<"$eff" || return 0
    logger -t "$NAME" -p auth.info -- "password SSH login is enabled (advisory only; not changed)" || true
    cat >&2 <<'EOF'

NOTE: SSH password login is ENABLED (script default: left on).
  You may want key-only login (PasswordAuthentication no), but consider first:
  - Lockout: if your key is lost or authorized_keys is wiped, the only way
    back in may be reflashing the box.
  - Firewalla Remote Support: support access uses a credential from the app,
    and Firewalla resets the pi password afterwards, which points to password
    login. Turning passwords off will likely break Remote Support.
  - Firewalla already randomizes the pi password on reboot, and this script
    rate-limits unauthenticated connections (MaxStartups/PerSource*).
  To disable: ssh-hardening.sh passwords off   (undo: passwords on)
  See CONFIGURATION.md "Password login" first.
EOF
}

# crlf_count FILE — number of lines ending in CR (Windows line endings).
crlf_count() { grep -c $'\r$' -- "$1" 2>/dev/null || true; }

# prune_backups FILE NEW — keep only the newest BACKUP_KEEP FILE.bak-* copies. NEW, the one just
# made, always stays: with the clock behind (early boot) its time can be the oldest.
prune_backups() {
    local f=$1 new=$2 old
    mapfile -t old < <(find "$(dirname -- "$f")" -maxdepth 1 -type f -name "$(basename -- "$f").bak-*" \
            ! -name "$(basename -- "$new")" -printf '%T@\t%p\n' \
        | sort -rn | tail -n +"$BACKUP_KEEP" | cut -f2-)
    (( ${#old[@]} )) || return 0
    rm -f -- "${old[@]}"
    log info "pruned ${#old[@]} old backup(s) of $f (keeping $BACKUP_KEEP)"
}

# backup_file FILE — timestamped copy (owner/mode kept), then rotate. Prints the backup path.
# Returns 1, leaving no partial copy, if the backup is not a complete copy.
backup_file() {
    local f=$1 bak
    bak="$f.bak-$(date +%Y%m%d-%H%M%S-%N)"   # ns suffix: no same-second collisions
    # not timestamps: rotation sorts by mtime
    if ! { cp --preserve=mode,ownership -- "$f" "$bak" && cmp -s -- "$f" "$bak" && sync -- "$bak"; }; then
        rm -f -- "$bak"
        log err "cannot back up $f (disk full?)"
        return 1
    fi
    prune_backups "$f" "$bak"
    printf '%s' "$bak"
}

# has_key_lines FILE — true if FILE holds anything that looks like a public key.
has_key_lines() { grep -qE '(ssh-|ecdsa-|sk-)[^[:space:]]+[[:space:]]+AAAA' -- "$1" 2>/dev/null; }

# snapshot_originals — one-time pristine copy of each existing authorized_keys (never overwritten,
# so it must be complete: a temp file is renamed into place). A file without keys is not worth one.
snapshot_originals() {
    local f
    for f in "${AUTH_KEY_FILES[@]}"; do
        [[ -f $f && ! -e $f$ORIG_SUFFIX ]] || continue
        has_key_lines "$f" || continue
        if replace_file "$f" "$f$ORIG_SUFFIX" 2>/dev/null; then
            log info "saved pristine copy $f$ORIG_SUFFIX"
        else
            log warning "could not save pristine copy $f$ORIG_SUFFIX (read-only or full?); will retry next run"
        fi
    done
}

# restore_keys [--yes] — put each pristine copy back; current file is backed up (rotated) first.
restore_keys() {
    local yes=${1:-} f o bak reply added removed any=0
    for f in "${AUTH_KEY_FILES[@]}"; do
        o=$f$ORIG_SUFFIX
        [[ -f $o ]] || continue
        any=1
        if [[ -f $f ]] && cmp -s -- "$o" "$f"; then
            echo "SAME   $f matches its original; nothing to restore"
            rm -f -- "$o"; continue
        fi
        if ! has_key_lines "$o" && has_key_lines "$f"; then
            echo "KEPT   $f: the original held no keys, and restoring it would remove yours"
            rm -f -- "$o"; continue
        fi
        added=$(sort -u -- "$f" 2>/dev/null | comm -13 <(sort -u -- "$o") - | grep -c . || true)
        removed=$(sort -u -- "$f" 2>/dev/null | comm -23 <(sort -u -- "$o") - | grep -c . || true)
        echo "RESTORE $f <- $o"
        echo "        lines added since install: $added (will be dropped), removed since install: $removed (will come back)"
        if [[ $yes != --yes ]]; then
            [[ -t 0 ]] || die 5 "refusing to restore $f without a terminal; pass --yes"
            read -r -p "        Restore $f? [y/N] " reply
            [[ $reply == [yY] ]] || { echo "        skipped"; continue; }
        fi
        if [[ -f $f ]]; then
            bak=$(backup_file "$f") || die 1 "$f was not changed"
            echo "        current file saved as $bak"
        fi
        replace_file "$o" "$f" || die 1 "cannot write $f; it was not changed"
        rm -f -- "$o"
        log notice "restored $f from $o"
        echo "        restored"
    done
    (( any )) || echo "No pristine copies (*$ORIG_SUFFIX) found; nothing to restore."
}

# fix_crlf — strip CR line endings from authorized_keys files, backing each up first.
fix_crlf() {
    local f n bak
    make_work
    for f in "${AUTH_KEY_FILES[@]}"; do
        [[ -f $f ]] || continue
        n=$(crlf_count "$f")
        if (( n == 0 )); then echo "OK     $f: no CRLF lines"; continue; fi
        bak=$(backup_file "$f") || die 1 "$f was not changed"
        cp -p -- "$bak" "$WORK/keys"
        sed 's/\r$//' -- "$bak" >"$WORK/keys"
        # A key added since the backup (ssh-copy-id) would be lost.
        cmp -s -- "$bak" "$f" || die 1 "$f changed while it was being fixed; not touched. Run fix-crlf again"
        replace_file "$WORK/keys" "$f" || die 1 "cannot write $f; it was not changed"
        echo "FIXED  $f: $n CRLF line(s) stripped; backup $bak (keeping newest $BACKUP_KEEP)"
        log notice "stripped CRLF from $n line(s) in $f; backup $bak"
    done
}

# preflight — list pi's authorized keys + RSA host key with verdicts; fail if none would be accepted.
preflight() {
    local t b src fp comment verdict note weak=0 block=0 dup=0
    local -A seen=()
    printf '%-7s  %-19s  %-50s  %s\n' VERDICT KEY FINGERPRINT "COMMENT  [FILE]"
    while read -r t b src fp comment; do
        note=""
        case $t in
            ED25519|ED25519-SK) verdict=OK ;;
            RSA) if (( b >= MIN_RSA_BITS )); then verdict=OK; else verdict=WEAK; weak=1; fi ;;
            *)   if pq_key_ok "$t"; then verdict=OK; else verdict=BLOCK; block=1; fi ;;
        esac
        [[ $src == "${AUTH_KEY_FILES[0]}" ]] || note="  [$src]"
        if [[ -n ${seen[$src $fp]:-} ]]; then note+="  (duplicate)"; dup=1; fi
        seen[$src $fp]=1
        printf '%-7s  %-19s  %-50s  %s%s\n' "$verdict" "$t-$b" "$fp" "${comment:-<no comment>}" "$note"
    done < <(key_inventory)
    (( weak ))  && echo "WEAK : RSA < $MIN_RSA_BITS bits -> RequiredRSASize (OpenSSH 9.1+) / ED25519-only mode skipped. Remove/replace that key."
    (( dup ))   && echo "DUP  : same key listed more than once; harmless, safe to prune."
    (( block )) && echo "BLOCK: non-policy key type -> PubkeyAcceptedAlgorithms skipped. Remove/replace to enable it."
    local f n
    for f in "${AUTH_KEY_FILES[@]}"; do
        [[ -f $f ]] || continue
        n=$(crlf_count "$f")
        (( n )) && echo "CRLF : $f has $n line(s) with Windows line endings (breaks line-end matching in edits). Fix: ssh-hardening.sh fix-crlf"
    done
    has_pi_key || { key_howto; exit 4; }
    echo "PASS"
    password_advisory
}

usage() { awk '/^# Usage:/{p=1} p&&!/^#/{exit} p{sub(/^# ?/,""); print}' "$0"; }

main() {
    local mode=${1:-apply}
    [[ $mode == -h || $mode == --help ]] && { usage; exit 0; }
    [[ $mode == -V || $mode == --version ]] && { echo "$NAME $VERSION"; exit 0; }
    [[ $mode =~ ^(apply|enforce|check|preflight|fix-crlf|restore-keys|remove|passwords|test-alert)$ ]] || { usage >&2; exit 3; }
    (( EUID == 0 )) || exec sudo -n -- /bin/bash "$(readlink -f "$0")" "$mode" "${@:2}"
    [[ $mode != test-alert ]] || { test_alert; exit 0; }
    load_conf
    readonly PREF_KEX PREF_CIPHERS PREF_MACS PREF_HOSTKEY PREF_PUBKEY ALLOW_RSA_PUBKEYS MIN_RSA_BITS BACKUP_KEEP
    command -v sshd >/dev/null || die 3 "sshd not found"

    trap 'on_err $LINENO' ERR
    trap cleanup EXIT
    trap 'exit 129' HUP; trap 'exit 130' INT; trap 'exit 143' TERM
    [[ -d $PRIVSEP_DIR ]] || install -d -m 0755 "$PRIVSEP_DIR"
    exec 9>"$LOCK"
    flock -w 60 9 || die 3 "lock busy: $LOCK"

    case $mode in
        apply)
            # At boot without a key, install the watchdog anyway: it hardens once a key is added.
            if [[ $(readlink -f "$0") == "$(readlink -f "$PMD")" ]] && ! has_pi_key; then install_bin; install_watchdog; fi
            require_pi_key; snapshot_originals; install_bin; enforce; install_watchdog ;;
        enforce) revive_watchdog; require_pi_key; enforce ;;
        check)   check ;;
        preflight) preflight ;;
        fix-crlf)  snapshot_originals; fix_crlf ;;
        restore-keys) restore_keys "${@:2}" ;;
        passwords) passwords_cmd "${@:2}" ;;
        remove)  remove ;;
    esac
    # The hardening is in place, but not as the user configured it.
    if (( CONF_BAD )) && [[ $mode =~ ^(apply|enforce|check)$ ]]; then
        die 3 "$CONF_BAD setting(s) in $CONF_FILE refused (see above); defaults are in effect for them"
    fi
}

main "$@"
