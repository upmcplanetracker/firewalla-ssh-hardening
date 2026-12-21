#!/bin/bash
# uninstall.sh — fully undo firewalla-ssh-hardening.
#
#   ./uninstall.sh              remove hardening, then offer to restore authorized_keys
#   ./uninstall.sh --yes        same, restore without prompting
#   ./uninstall.sh --keep-keys  remove hardening, leave authorized_keys as it is now
#
# Steps: drop-in + watchdog + (our) Include line removed and sshd reloaded;
# authorized_keys put back from the pristine *.orig-ssh-hardening copy taken on
# first install (current file backed up first); password setting and the
# post_main.d script deleted so nothing re-applies at boot.

set -Eeuo pipefail

readonly DEST=/home/pi/.firewalla/config/post_main.d/ssh-hardening.sh
readonly PW_STATE=/home/pi/.firewalla/config/ssh-hardening.passwords

yes="" keep=0
for a in "$@"; do
    case $a in
        --yes) yes=--yes ;;
        --keep-keys) keep=1 ;;
        -h|--help) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $a" >&2; exit 3 ;;
    esac
done

[[ -x $DEST ]] || { echo "Not installed: $DEST"; exit 0; }

echo "== Removing hardening (drop-in, watchdog, Include line if added)"
"$DEST" remove

if (( keep )); then
    echo "== Keeping authorized_keys as-is (--keep-keys)"
else
    echo "== Restoring original authorized_keys"
    "$DEST" restore-keys ${yes:+"$yes"}
fi

rm -f "$PW_STATE" "$DEST"
echo "Uninstalled. sshd is back to Firewalla's defaults (password login per Firewalla)."
echo "Left in place (delete if unwanted): ~/.ssh/authorized_keys.bak-*  ~/.firewalla/config/ssh-hardening.conf"
