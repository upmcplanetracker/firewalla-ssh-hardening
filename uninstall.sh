#!/bin/bash
# uninstall.sh — fully undo firewalla-ssh-hardening.
#
#   ./uninstall.sh              remove hardening, then offer to restore authorized_keys
#   ./uninstall.sh --yes        same, restore without prompting
#   ./uninstall.sh --keep-keys  remove hardening, leave authorized_keys as it is now
#
# Steps: the post_main.d script is renamed first, so a reboot can't re-apply anything if a later
# step stops (run uninstall.sh again to finish); drop-in + watchdog + (our) Include line removed and sshd reloaded;
# authorized_keys put back from the pristine *.orig-ssh-hardening copy taken on
# first install (current file backed up first); password and NIST settings and the script deleted.

set -Eeuo pipefail

readonly DEST=/home/pi/.firewalla/config/post_main.d/ssh-hardening.sh
readonly DISABLED=$DEST.disabled      # Firewalla runs only *.sh
readonly PW_STATE=/home/pi/.firewalla/config/ssh-hardening.passwords
readonly NIST_STATE=/home/pi/.firewalla/config/ssh-hardening.nist
readonly NIST_HOSTKEY=/home/pi/.firewalla/config/ssh-hardening_host_ecdsa384_key

yes="" keep=0
for a in "$@"; do
    case $a in
        --yes) yes=--yes ;;
        --keep-keys) keep=1 ;;
        -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $a" >&2; exit 3 ;;
    esac
done

if [[ -f $DEST ]]; then mv -f -- "$DEST" "$DISABLED"; fi
[[ -f $DISABLED ]] || { echo "Not installed: $DEST"; exit 0; }

echo "== Removing hardening (drop-in, watchdog, Include line if added)"
bash "$DISABLED" remove

if (( keep )); then
    echo "== Keeping authorized_keys as-is (--keep-keys)"
else
    echo "== Restoring original authorized_keys"
    bash "$DISABLED" restore-keys ${yes:+"$yes"}
fi

rm -f "$PW_STATE" "$NIST_STATE" "$DISABLED"
# Written by root into pi's folder, which pi can delete from.
rm -f "$NIST_HOSTKEY" "$NIST_HOSTKEY.pub"
echo "Uninstalled. sshd is back to Firewalla's defaults (password login per Firewalla)."
echo "Left in place (delete if unwanted): ~/.ssh/authorized_keys.bak-*  ~/.firewalla/config/ssh-hardening.conf  ~/.firewalla/config/ssh-hardening-notify.conf"
